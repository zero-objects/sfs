//! sfs-sync — synchronise an sfs container with its other replicas through a
//! relay (sfs-saas) and its ring.
//!
//! # Usage
//!
//! ```text
//! sfs-sync init   <container.sfs> <https://host:port> <account> [options]
//! sfs-sync run    <container.sfs> <https://host:port> <account> [--follow] [--alias N] [options]
//! sfs-sync reader on|off <https://host:port> <account> [options]
//! sfs-sync status <container.sfs>
//!
//! options: [--state-dir DIR] [--password-env VAR] [--cert-env VAR]
//! ```
//!
//! **Secrets are NEVER passed on the command line** (process listing leak).
//! The password must be in an environment variable (default: `SFS_PASSWORD`).
//! The self-signed cert DER (base64) is read from `--cert-env` (default
//! `SFS_CERT_DER_B64`).
//!
//! The ring client's state file lies next to the container as
//! `<container>.ring-state`, or in `--state-dir`.
//!
//! A container that `sfsd` serves is synced by `sfsd --relay`: the two run the
//! same rounds (`sfs_saas::rounds`).
//!
//! `sfs-sync` holds no identity (no writer key, no X25519 key for a key
//! grant): it applies no re-key.  After the container's owner re-keyed
//! (removed a member), a round reports `rekey pending`; the replica stays at
//! its key epoch.
//!
//! Exit codes: 0 success, also when SIGINT or SIGTERM ended `run --follow`
//! after its running round; 1 error; 130 SIGINT or SIGTERM and the running
//! round did not end within 5 s.
#![forbid(unsafe_code)]

use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use sfs_core::Engine;
use sfs_saas::net::NetTransport;
use sfs_saas::recovery::{generate_recovery_code, wrap_root_key_recovery};
use sfs_saas::rounds::{self, Account, ReplicaFiles, RoundError, RoundOptions, SyncRoundResult, Wakes};
use sfs_saas::srp;
use sfs_sync::RingClient;

const USAGE: &str = "Usage: sfs-sync init   <container.sfs> <url> <account> [options]
       sfs-sync run    <container.sfs> <url> <account> [--follow] [--alias N] [options]
       sfs-sync reader on|off <url> <account> [options]
       sfs-sync status <container.sfs>

Synchronise an sfs container with its other replicas through a relay.

The old call without a subcommand (`sfs-sync <container> <url> <account>`) and
the options --once, --interval and --status are gone: use `run` (one round),
`run --follow` (loop) and `status`.

  init     Provision a NEW client-side-encrypted container + account: generates
           a RANDOM 32-byte root key, creates the container under it,
           SRP-registers the account, uploads the password-wrapped root key,
           wraps the key under a freshly-generated recovery code (uploading the
           recovery blob + recovery SRP verifier), and prints the recovery code
           ONCE.  The real root key never reaches the server — only the two
           wrapped blobs do.
  run      One sync round: pull from the relay's ring, F7 when the replica needs
           it (a gap, a change whose blocks the ring did not carry, the reading
           client switched on, a new ring state) against the relay's reading
           client or, while that is off, against the other replicas that are
           there (they run --follow or `sfsd --relay`), publish.  The F7 need
           is kept until an F7 ran.  With --follow: rounds over one
           connection, one as soon as the ring has something new, until
           SIGINT or SIGTERM (exit 0 when the running round ends within 5 s,
           else exit 130).  The ring client's state lies in
           <container>.ring-state.
           sfs-sync holds no identity (writer key, key-grant key): it applies
           no re-key.  After the owner re-keyed the container, a round prints
           `rekey pending` and the replica stays at its key epoch.
  reader   Switch the relay's reading client on or off for the account.  While
           it is on, the relay keeps an encrypted copy of what the replicas
           send, for those that were away longer than the ring reaches.  `off`
           deletes that copy; after `on`, the replicas fill a new one in their
           next rounds.
  status   Print local state (units + conflicts) and exit (no network, no key).

Options:
  --follow             (run) Loop until SIGINT/SIGTERM.
  --alias N            (run) Host alias of this replica.  Required on the first
                       `run` of a container: it is stored in
                       <container>.sfs-sync-alias and used afterwards; a
                       different value later is an error.  Replicas of one
                       container need distinct aliases.
  --state-dir DIR      (run) Keep <container>.ring-state and
                       <container>.sfs-sync-alias in DIR instead of beside the
                       container.  Needed for a container on a device.
  --password-env VAR   Environment variable holding the password (default: SFS_PASSWORD).
                       NEVER pass the password as a command-line argument.
  --cert-env VAR       Env var holding the server cert DER as base64
                       (default: SFS_CERT_DER_B64).
  -h, --help           Show this help and exit 0.

Exit codes:
  0    Success (also SIGINT/SIGTERM when the running round ended within 5 s).
  1    Error (bad arguments, I/O failure, authentication error).
  130  SIGINT/SIGTERM and the running round did not end within 5 s.";

/// Seconds the relay holds the question for new entries in `run --follow`.
const FOLLOW_WAIT_SECS: u32 = 30;
/// Time a round may take to finish after SIGINT/SIGTERM before the process
/// exits anyway.
const STOP_GRACE: Duration = Duration::from_secs(5);
/// Exit code when SIGINT/SIGTERM forced the exit after [`STOP_GRACE`].
const EXIT_FORCED: i32 = 130;

// ── Argument parsing ──────────────────────────────────────────────────────────

#[derive(Clone, Copy, PartialEq, Eq)]
enum Command {
    Init,
    Run,
    Reader(bool),
    Status,
}

struct SyncArgs {
    cmd: Command,
    /// Empty for `reader`.
    container: String,
    url: String,
    account: String,
    follow: bool,
    alias: Option<u16>,
    state_dir: Option<PathBuf>,
    password_env: String,
    cert_env: String,
}

enum Parsed {
    Help,
    Bad(String),
    Args(SyncArgs),
}

fn parse_args(mut argv: impl Iterator<Item = String>) -> Parsed {
    let _ = argv.next(); // skip argv[0]
    let mut positionals: Vec<String> = Vec::new();
    let mut follow = false;
    let mut alias: Option<u16> = None;
    let mut state_dir: Option<PathBuf> = None;
    let mut password_env = "SFS_PASSWORD".to_string();
    let mut cert_env = "SFS_CERT_DER_B64".to_string();

    let mut it = argv.peekable();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => return Parsed::Help,
            "--follow" => follow = true,
            "--alias" => {
                let val = match it.next() {
                    Some(v) => v,
                    None => return Parsed::Bad("--alias requires a value".into()),
                };
                match val.parse::<u16>() {
                    Ok(n) => alias = Some(n),
                    Err(_) => return Parsed::Bad(format!("--alias: not a valid u16: {val}")),
                }
            }
            "--state-dir" => match it.next() {
                Some(v) => state_dir = Some(PathBuf::from(v)),
                None => return Parsed::Bad("--state-dir requires a value".into()),
            },
            "--password-env" => {
                password_env = match it.next() {
                    Some(v) => v,
                    None => return Parsed::Bad("--password-env requires a value".into()),
                };
            }
            "--cert-env" => {
                cert_env = match it.next() {
                    Some(v) => v,
                    None => return Parsed::Bad("--cert-env requires a value".into()),
                };
            }
            s if s.starts_with("--") => {
                return Parsed::Bad(format!("unknown flag: {s}"));
            }
            _ => positionals.push(arg),
        }
    }

    let mut pos = positionals.into_iter();
    let sub = match pos.next() {
        Some(s) => s,
        None => return Parsed::Bad("missing subcommand (init, run, reader, status)".into()),
    };
    let rest: Vec<String> = pos.collect();
    let (cmd, want) = match sub.as_str() {
        "init" => (Command::Init, 3),
        "run" => (Command::Run, 3),
        "status" => (Command::Status, 1),
        "reader" => {
            let on = match rest.first().map(String::as_str) {
                Some("on") => true,
                Some("off") => false,
                _ => return Parsed::Bad("reader: expected `on` or `off`".into()),
            };
            (Command::Reader(on), 3)
        }
        other => {
            return Parsed::Bad(format!(
                "unknown subcommand: {other} (the old call without a subcommand is gone; to sync use `run <container> <url> <account>`)"
            ))
        }
    };
    if rest.len() != want {
        return Parsed::Bad(format!(
            "{sub}: expected {} argument(s) after the subcommand, got {}",
            want,
            rest.len()
        ));
    }
    if follow && cmd != Command::Run {
        return Parsed::Bad("--follow belongs to `run`".into());
    }
    if alias.is_some() && cmd != Command::Run {
        return Parsed::Bad("--alias belongs to `run`".into());
    }
    if state_dir.is_some() && cmd != Command::Run {
        return Parsed::Bad("--state-dir belongs to `run`".into());
    }
    let mut rest = rest.into_iter();
    let (container, url, account) = match cmd {
        Command::Status => (rest.next().unwrap_or_default(), String::new(), String::new()),
        Command::Reader(_) => {
            let _ = rest.next(); // on|off
            (String::new(), rest.next().unwrap_or_default(), rest.next().unwrap_or_default())
        }
        _ => (
            rest.next().unwrap_or_default(),
            rest.next().unwrap_or_default(),
            rest.next().unwrap_or_default(),
        ),
    };
    Parsed::Args(SyncArgs { cmd, container, url, account, follow, alias, state_dir, password_env, cert_env })
}

// ── Main ──────────────────────────────────────────────────────────────────────

fn main() -> ExitCode {
    let args = match parse_args(std::env::args()) {
        Parsed::Help => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Parsed::Bad(msg) => {
            eprintln!("sfs-sync: {msg}");
            eprintln!("{USAGE}");
            return ExitCode::FAILURE;
        }
        Parsed::Args(a) => a,
    };
    let done = match args.cmd {
        Command::Init => return run_init(args),
        Command::Status => run_status(&args),
        Command::Reader(on) => run_reader(&args, on),
        Command::Run => run_sync(&args),
    };
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("sfs-sync: {e}");
            ExitCode::FAILURE
        }
    }
}

/// `status`: local manifest read, no network, no key.  A keyed container
/// needs its root key, which this mode does not fetch (the network path is
/// `run`).
fn run_status(args: &SyncArgs) -> Result<(), String> {
    let engine = Engine::open(Path::new(&args.container)).map_err(|e| format!("cannot open {}: {e}", args.container))?;
    let manifest = engine.sync_manifest().map_err(|e| format!("status: manifest: {e}"))?;
    let result = rounds::local_status(&engine).map_err(|e| format!("status: {e}"))?;
    println!("units: {}", manifest.len());
    print_lines(&result.name_conflict_lines(&args.container));
    if result.conflicts.is_empty() {
        println!("conflicts: none");
        return Ok(());
    }
    println!("conflicts ({}):", result.conflicts.len());
    for (key, strains) in &result.conflicts {
        println!("  {key}  [{strains} strains]");
    }
    Ok(())
}

fn print_lines(lines: &[String]) {
    lines.iter().for_each(|l| println!("{l}"));
}

/// The account the options name, and a login to it.
fn log_in(args: &SyncArgs) -> Result<(Account, NetTransport), String> {
    let account = Account::from_env(&args.url, &args.account, &args.password_env, &args.cert_env)?;
    let login = account.login().map_err(|e| format!("login failed: {e}"))?;
    Ok((account, login))
}

/// `reader on|off`: switch the relay's reading client for the account.
fn run_reader(args: &SyncArgs, on: bool) -> Result<(), String> {
    let (_, login) = log_in(args)?;
    login.set_reader(on).map_err(|e| format!("reader {}: {e}", if on { "on" } else { "off" }))?;
    println!("reader: {}", if on { "on" } else { "off (the relay deleted its copy)" });
    Ok(())
}

/// `run`: one round, or with `--follow` rounds until SIGINT/SIGTERM.
fn run_sync(args: &SyncArgs) -> Result<(), String> {
    let container = Path::new(&args.container);
    let files = ReplicaFiles::new(container, args.state_dir.as_deref())?;
    let (alias, store_alias) = files.alias(args.alias)?;
    let (account, login) = log_in(args)?;
    // The container opens under its own root key, which the account holds
    // wrapped under the password: every block a round sends is sealed under a
    // key the relay never has.
    let root_key = account.root_key(&login).map_err(|e| format!("{e} (run `sfs-sync init` first?)"))?;
    let mut engine =
        Engine::open_with_key(container, root_key).map_err(|e| format!("cannot open {} with root key: {e}", args.container))?;
    if store_alias {
        files.store_alias(alias)?;
    }
    engine.set_local_alias(alias);
    let mut ring_state = files.ring_client()?;

    // SIGINT and SIGTERM end the loop after the running round, a wait for the
    // ring at once.  A round that hangs on the network ends with the process
    // after a grace period: the ring state is saved after every read and post,
    // and entries applied again change nothing.
    let wakes = Wakes::new();
    let waker = wakes.waker();
    ctrlc::set_handler(move || {
        waker.stop();
        std::thread::sleep(STOP_GRACE);
        eprintln!("sfs-sync: stopping (the running round did not end in {STOP_GRACE:?})");
        std::process::exit(EXIT_FORCED);
    })
    .map_err(|e| format!("cannot install the signal handler: {e}"))?;

    if !args.follow {
        let result = one_round(&mut engine, &mut ring_state, &account, login);
        print_lines(&result.map_err(|e| format!("sync round failed: {e}"))?.lines(&args.container));
        return Ok(());
    }
    let opts = RoundOptions { wait_secs: FOLLOW_WAIT_SECS, ..RoundOptions::default() };
    let mut first = true;
    rounds::follow(&mut engine, &mut ring_state, &account, Some(login), &wakes, &opts, &mut |round| {
        match round {
            Ok(result) if first || !result.is_quiet() => {
                print_lines(&result.lines(&args.container));
                first = false;
            }
            Ok(_) => {}
            Err(e) => eprintln!("sfs-sync: sync round failed: {e}"),
        }
        ControlFlow::Continue(())
    })
    .map_err(|e| format!("the rounds ended: {e}"))
}

/// One round; with an account token that expired a second one after a login.
fn one_round(
    engine: &mut Engine,
    ring_state: &mut RingClient,
    account: &Account,
    login: NetTransport,
) -> Result<SyncRoundResult, RoundError> {
    let opts = RoundOptions::default();
    match rounds::sync_once(engine, ring_state, &account.target(&login), &opts) {
        Err(RoundError::Auth) => {
            let login = account.login().map_err(|e| RoundError::Failed(format!("login after a refused token: {e}")))?;
            rounds::sync_once(engine, ring_state, &account.target(&login), &opts)
        }
        result => result,
    }
}

// ── init subcommand ─────────────────────────────────────────────────────────

/// Provision a fresh client-side-encrypted container + account.
///
/// Generates a RANDOM 32-byte root key, creates the container under it,
/// SRP-registers the account, uploads the password-wrapped root key, wraps the
/// key under a fresh recovery code (uploading the recovery blob + recovery SRP
/// verifier), and prints the recovery code ONCE.  The real root key NEVER
/// reaches the server — only the two wrapped blobs do.
fn run_init(args: SyncArgs) -> ExitCode {
    use rand::RngCore;

    let container_path = Path::new(&args.container);
    if container_path.exists() {
        eprintln!(
            "sfs-sync init: refusing to overwrite existing path {}",
            args.container
        );
        return ExitCode::FAILURE;
    }

    let account = match Account::from_env(&args.url, &args.account, &args.password_env, &args.cert_env) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("sfs-sync init: {e}");
            return ExitCode::FAILURE;
        }
    };

    // 1. Generate a RANDOM 32-byte root key via the OS CSPRNG.
    let mut root_key = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut root_key);

    // 2. Create the container encrypted under the real key.
    let engine = match Engine::create_with_key(container_path, root_key) {
        Ok(e) => e,
        Err(e) => {
            eprintln!("sfs-sync init: cannot create {}: {e}", args.container);
            return ExitCode::FAILURE;
        }
    };
    drop(engine); // close before any network step

    // 3. Derive the password SRP credential (fresh random salt).
    let mut salt_bytes = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut salt_bytes);
    let salt_hex = hex::encode(salt_bytes);
    let x = srp::compute_x(&salt_hex, &account.name, &account.password);
    let verifier = srp::compute_verifier(&x);

    // 4. Wrap the root key under the password (self-describing envelope: a fresh
    //    16-byte Argon2 salt is embedded so the daemon can unwrap with only the
    //    password).  The KEK never leaves the client.
    let mut wrap_salt = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut wrap_salt);
    let wrapped = match srp::wrap_root_key_envelope(&account.password, &wrap_salt, &root_key) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("sfs-sync init: failed to wrap root key: {e}");
            return ExitCode::FAILURE;
        }
    };

    // 5. Register the account WITH the wrapped root-key blob.
    if let Err(e) = NetTransport::register(
        &account.url,
        &account.cert_der,
        &account.name,
        &salt_hex,
        &verifier,
        Some(&wrapped),
    ) {
        eprintln!("sfs-sync init: register failed: {e}");
        return ExitCode::FAILURE;
    }

    // 6. Log in to obtain an authenticated transport for the recovery uploads.
    let transport = match account.login() {
        Ok(t) => t,
        Err(e) => {
            eprintln!("sfs-sync init: login after register failed: {e}");
            return ExitCode::FAILURE;
        }
    };

    // 7. Generate a recovery code and wrap the SAME real root key under it.
    let code = generate_recovery_code();
    let recovery_blob = match wrap_root_key_recovery(&code, &root_key) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("sfs-sync init: recovery wrap failed: {e}");
            return ExitCode::FAILURE;
        }
    };
    if let Err(e) = transport.put_recovery_blob(recovery_blob) {
        eprintln!("sfs-sync init: recovery-blob upload failed: {e}");
        return ExitCode::FAILURE;
    }

    // 8. Register the recovery SRP verifier (derived from the code; the server
    //    never sees the code).  Use the FORMATTED code (with hyphens) as the SRP
    //    secret — matching `sfs-recovery recover`, which calls `recovery_login`
    //    with the formatted code.
    let mut rec_salt_bytes = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut rec_salt_bytes);
    let rec_salt_hex = hex::encode(rec_salt_bytes);
    let rec_x = srp::compute_x(&rec_salt_hex, &args.account, &code);
    let rec_verifier = srp::compute_verifier(&rec_x);
    if let Err(e) = transport.put_recovery_credential(&rec_salt_hex, &rec_verifier) {
        eprintln!("sfs-sync init: recovery-credential upload failed: {e}");
        return ExitCode::FAILURE;
    }

    // 9. Print the recovery code ONCE.
    println!("Container initialised: {}", args.container);
    println!("Account registered:    {}", args.account);
    println!("Root key generated client-side and wrapped (server holds ONLY ciphertext).");
    println!();
    println!("╔══════════════════════════════════════════════════════════════════════╗");
    println!("║  RECOVERY CODE — shown ONCE.  Store it safely.                      ║");
    println!("╚══════════════════════════════════════════════════════════════════════╝");
    println!();
    println!("{code}");
    println!();
    println!("Tip: split this code into Shamir shares with `sfs-recovery split`.");

    ExitCode::SUCCESS
}
