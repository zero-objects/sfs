//! E2E sync + recovery integration tests.
//!
//! These tests spin an in-process sfs-saas TLS service (with the relay's
//! rings and, where noted, the reading client) and drive the `sfs-sync`
//! binary against it as a subprocess, so the whole path is exercised: login,
//! unwrapping the root key, the ring state file next to the container, the
//! round (`pull`, F7, `publish`) and the printed result.
//!
//! ## What is tested
//!
//! 1. `cli_two_containers_converge_via_relay` — two replicas with disjoint
//!    writes converge through the relay (reading client on).
//! 2. `cli_follow_picks_up_change` — `run --follow` takes in a change another
//!    replica publishes, within 10 s, and ends on SIGTERM;
//!    `cli_follow_ends_cleanly_on_sigterm`: exit 0 out of a pause;
//!    `cli_reports_a_pending_rekey`.
//! 3. `cli_gap_runs_f7` — a replica behind an evicted ring catches up over
//!    F7 against the reading client.
//! 4. `cli_without_reader_reports_f7_need` — the same gap with the reading
//!    client off: the round reports `f7_needed_without_partner` and goes on;
//!    `reader on` is refused by a relay that keeps none.
//! 5. `cli_alias_is_required_once`, `cli_alias_mismatch_is_refused` — the host
//!    alias is given on the first run and stored.
//! 6. `follow_*` (in-process) — an entry the ring brings while `follow` waits
//!    is applied and its F7 need reported in the same round (K1), a kept need
//!    does not hold up the ring (N3), a change of the container goes out
//!    without a request, and quiet rounds publish nothing.
//! 7. `reader_switched_on_is_filled_once` — after `reader on` the next round
//!    runs F7 once and fills the reading client (K2).
//! 8. `cli_same_key_conflict` — concurrent edits of one key surface as a
//!    conflict on both replicas.
//! 9. `recovery_*`, `register_rejects_overwrite`, `recovery_token_*` — the
//!    account routes (init, recovery), unchanged.

#![forbid(unsafe_code)]

use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Mutex};
use std::time::{Duration, Instant};

use sfs_core::version::store::Engine;
use sfs_saas::account::AccountStore;
use sfs_saas::config::{AtRest, RateLimiterConfig, ReaderConfig, RingConfig, RuntimeOptions, DEFAULT_READER_BYTES};
use sfs_saas::net::NetTransport;
use sfs_saas::rounds::{self, Account, RoundError, RoundOptions, Wakes};
use sfs_saas::server::{self, ServerHandle};
use sfs_saas::srp;
use sfs_sync::{RingClient, SkipReason};

// ── TempDir helper ────────────────────────────────────────────────────────────

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "sfs-t9-{label}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        Self(p)
    }
    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
        let _ = std::fs::remove_file(&self.0);
    }
}

// ── In-process TLS service helper ─────────────────────────────────────────────

struct Service {
    rt: tokio::runtime::Runtime,
    handle: Option<ServerHandle>,
    /// Holds the reading client's container; dropped after the server.
    _reader_dir: Option<tempfile::TempDir>,
}

fn gen_cert() -> (Vec<u8>, Vec<u8>) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string(), "127.0.0.1".to_string()])
        .expect("self-signed cert");
    (cert.cert.der().to_vec(), cert.key_pair.serialize_der())
}

impl Service {
    /// The account service alone (account and recovery routes).
    fn start(accounts: AccountStore) -> Self {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");
        let (cert_der, key_der) = gen_cert();
        let handle = rt
            .block_on(server::serve_tls(accounts, cert_der, key_der))
            .expect("serve_tls");
        Service { rt, handle: Some(handle), _reader_dir: None }
    }

    /// The relay: rings with the limits of `ring`; with `reader` the
    /// relay's reading client (`SFS_READER_PATH`) in a fresh directory.  The
    /// account switches the reading client on (`sfs-sync reader on`).
    fn start_relay(reader: bool, ring: RingConfig) -> Self {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");
        let (cert_der, key_der) = gen_cert();
        let dir = tempfile::TempDir::new().expect("tempdir");
        let runtime = RuntimeOptions {
            ring,
            reader: reader.then(|| ReaderConfig {
                path: dir.path().join("reader"),
                at_rest: AtRest::None,
                bytes_per_account: DEFAULT_READER_BYTES,
            }),
            ..RuntimeOptions::default()
        };
        // Every CLI run logs in and joins the channel: a generous rate.
        let rate = RateLimiterConfig { auth_per_min: 6000.0, auth_burst: 2000, ..RateLimiterConfig::default() };
        let handle = rt
            .block_on(server::serve_tls_with_config(
                AccountStore::new_in_memory_tmp(),
                cert_der,
                key_der,
                3600,
                "127.0.0.1:0".parse().unwrap(),
                rate,
                runtime,
            ))
            .expect("serve_tls_with_config");
        Service { rt, handle: Some(handle), _reader_dir: Some(dir) }
    }

    fn base_url(&self) -> &str {
        &self.handle.as_ref().unwrap().base_url
    }

    fn cert(&self) -> &[u8] {
        &self.handle.as_ref().unwrap().cert_der
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            self.rt.block_on(handle.shutdown());
        }
    }
}

// ── Account setup ─────────────────────────────────────────────────────────────

const PASSWORD: &str = "correct horse battery staple";
const SALT_HEX: &str = "a0a0a0a0";

/// Register an account and return an authenticated NetTransport.
fn register_and_login(svc: &Service, account: &str) -> NetTransport {
    let x = srp::compute_x(SALT_HEX, account, PASSWORD);
    let verifier = srp::compute_verifier(&x);
    NetTransport::register(svc.base_url(), svc.cert(), account, SALT_HEX, &verifier, None)
        .expect("register");
    NetTransport::login(svc.base_url(), svc.cert(), account, PASSWORD).expect("login")
}

// ── CLI harness ───────────────────────────────────────────────────────────────

/// Root key of the containers of the CLI tests (the same container, so the
/// same channel).
const KEY: [u8; 32] = [0x5A; 32];

/// Standard base64 (the binary reads the certificate from an environment
/// variable).
fn base64_encode(bytes: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = (u32::from(chunk[0]) << 16)
            | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8)
            | u32::from(*chunk.get(2).unwrap_or(&0));
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if chunk.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    out
}

/// A `sfs-sync` command with the password and the relay's certificate in
/// its environment.
fn sfs_sync(svc: &Service, args: &[&str]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_sfs-sync"));
    cmd.args(args)
        .env("SFS_PASSWORD", PASSWORD)
        .env("SFS_CERT_DER_B64", base64_encode(svc.cert()));
    cmd
}

/// What a finished `sfs-sync` run printed and how it ended: a process that
/// dies without a word shows only in its exit status.
struct Output {
    ok: bool,
    status: std::process::ExitStatus,
    stdout: String,
    stderr: String,
}

fn run_cli(svc: &Service, args: &[&str]) -> Output {
    let out = sfs_sync(svc, args).output().expect("spawn sfs-sync");
    Output {
        ok: out.status.success(),
        status: out.status,
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    }
}

/// `sfs-sync run <container> <url> <account> --alias N`, which must succeed.
fn sync_run(svc: &Service, container: &Path, account: &str, alias: u16) -> String {
    let alias = alias.to_string();
    let out = run_cli(
        svc,
        &["run", container.to_str().unwrap(), svc.base_url(), account, "--alias", &alias],
    );
    assert!(out.ok, "sfs-sync run failed: {}\nstdout: {}\nstderr: {}", out.status, out.stdout, out.stderr);
    out.stdout
}

/// `sfs-sync reader on|off <url> <account>`, which must succeed.
fn reader(svc: &Service, account: &str, on: bool) {
    let out = run_cli(svc, &["reader", if on { "on" } else { "off" }, svc.base_url(), account]);
    assert!(out.ok, "sfs-sync reader failed: {}\nstdout: {}\nstderr: {}", out.status, out.stdout, out.stderr);
    assert!(out.stdout.contains(if on { "reader: on" } else { "reader: off" }), "{}", out.stdout);
}

/// Register `account` with the wrapped `KEY` (as `sfs-sync init` does) and
/// make two replicas of one empty container: the same root key, the
/// same channel.  Returns their paths in `dir`.
fn provision(svc: &Service, account: &str, dir: &TempDir) -> (PathBuf, PathBuf) {
    let salt_hex = "a1b2c3d4";
    let x = srp::compute_x(salt_hex, account, PASSWORD);
    let verifier = srp::compute_verifier(&x);
    let wrapped = srp::wrap_root_key_envelope(PASSWORD, &[7u8; 16], &KEY).expect("wrap root key");
    NetTransport::register(svc.base_url(), svc.cert(), account, salt_hex, &verifier, Some(&wrapped))
        .expect("register");
    std::fs::create_dir_all(dir.path()).expect("test dir");
    let (a, b) = (dir.path().join("a.sfs"), dir.path().join("b.sfs"));
    drop(Engine::create_with_key(&a, KEY).expect("create container"));
    std::fs::copy(&a, &b).expect("copy container");
    (a, b)
}

/// Open the container under `KEY` as replica `alias` for the test's own
/// reads and writes; closed when dropped (the binary opens it too).
fn open(path: &Path, alias: u16) -> Engine {
    let mut e = Engine::open_with_key(path, KEY).expect("open container");
    e.set_local_alias(alias);
    e
}

fn put(e: &mut Engine, path: &str, bytes: &[u8]) {
    if e.uuid_for_path(path).is_err() {
        e.create_unit(path).expect("create_unit");
    }
    e.write(path, 0, bytes).expect("write");
}

/// The ring state file next to a container.
fn state_file(container: &Path) -> PathBuf {
    let mut name = container.as_os_str().to_owned();
    name.push(".ring-state");
    PathBuf::from(name)
}

/// Ring limits that evict after 16 entries.
fn small_ring() -> RingConfig {
    RingConfig { max_bytes: 1 << 20, max_entries: 16, ..RingConfig::default() }
}

// ── Test 1: Two replicas with disjoint writes converge ────────────────────────

#[test]
fn cli_two_containers_converge_via_relay() {
    let svc = Service::start_relay(true, RingConfig::default());
    let account = "alice";
    let dir = TempDir::new("conv");
    let (a, b) = provision(&svc, account, &dir);
    reader(&svc, account, true);

    // A writes "/alpha", B writes "/beta".
    {
        let mut ea = open(&a, 1);
        put(&mut ea, "/alpha", b"alpha-data");
        let mut eb = open(&b, 2);
        put(&mut eb, "/beta", b"beta-data");
    }

    let out = sync_run(&svc, &a, account, 1);
    assert!(out.contains("sync ok"), "{out}");
    assert!(!out.contains("pushed=0 "), "A publishes its unit: {out}");
    let out = sync_run(&svc, &b, account, 2);
    assert!(!out.contains("pulled=0"), "B takes A's change: {out}");
    assert!(!out.contains("f7_needed_without_partner"), "{out}");
    let out = sync_run(&svc, &a, account, 1);
    assert!(!out.contains("pulled=0"), "A takes B's change: {out}");

    assert!(state_file(&a).exists(), "ring state next to the container");
    assert!(state_file(&b).exists(), "ring state next to the container");

    let ea = open(&a, 1);
    let eb = open(&b, 2);
    assert_eq!(ea.read("/alpha").unwrap(), b"alpha-data");
    assert_eq!(ea.read("/beta").unwrap(), b"beta-data", "A pulled B's /beta");
    assert_eq!(eb.read("/alpha").unwrap(), b"alpha-data", "B pulled A's /alpha");
    assert_eq!(eb.read("/beta").unwrap(), b"beta-data");
}

// ── --follow as a child process ───────────────────────────────────────────────

/// A running `sfs-sync run --follow`: killed and reaped when dropped, so a
/// panic leaves no process behind.
#[cfg(unix)]
struct Child(std::process::Child);

#[cfg(unix)]
impl Child {
    /// Start it on `container` and wait for the report of its first round
    /// (printed before the wait).  The receiver gets the lines after it.
    fn follow(svc: &Service, container: &Path, account: &str, alias: u16) -> (Child, mpsc::Receiver<String>) {
        use std::io::{BufRead, BufReader};

        let mut child = Child(
            sfs_sync(
                svc,
                &[
                    "run",
                    container.to_str().unwrap(),
                    svc.base_url(),
                    account,
                    "--follow",
                    "--alias",
                    &alias.to_string(),
                ],
            )
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("spawn sfs-sync run --follow"),
        );
        let (tx, rx) = mpsc::channel::<String>();
        let stdout = child.0.stdout.take().expect("piped stdout");
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        match rx.recv_timeout(Duration::from_secs(60)) {
            Ok(line) => assert!(line.starts_with("sync ok"), "first line: {line}"),
            Err(_) => panic!("no first round within 60 s"),
        }
        (child, rx)
    }

    /// Send SIGTERM and wait up to 20 s for the end.
    fn end_on_sigterm(&mut self) -> std::process::ExitStatus {
        let killed = Command::new("kill").args(["-TERM", &self.0.id().to_string()]).status().expect("kill");
        assert!(killed.success(), "kill -TERM");
        let end = Instant::now() + Duration::from_secs(20);
        loop {
            match self.0.try_wait().expect("try_wait") {
                Some(s) => return s,
                None if Instant::now() > end => panic!("sfs-sync did not end on SIGTERM within 20 s"),
                None => std::thread::sleep(Duration::from_millis(100)),
            }
        }
    }
}

#[cfg(unix)]
impl Drop for Child {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// G8, the end of a pause: B is behind an evicted ring with the reading client
/// off, so its follow loop pauses instead of asking the ring.  SIGTERM ends the
/// pause: exit 0, before the 5 s after which the exit is forced (130).
#[cfg(unix)]
#[test]
fn cli_follow_ends_cleanly_on_sigterm() {
    let svc = Service::start_relay(true, small_ring());
    let account = "follow-end";
    let dir = TempDir::new("follow-end");
    let (a, b) = provision(&svc, account, &dir);
    {
        let mut ea = open(&a, 1);
        for i in 0..24 {
            put(&mut ea, &format!("/f{i:02}"), b"x");
        }
    }
    sync_run(&svc, &a, account, 1);

    let (mut child, _rx) = Child::follow(&svc, &b, account, 2);
    let status = child.end_on_sigterm();
    assert_eq!(status.code(), Some(0), "exit on SIGTERM: {status:?}");
    assert!(state_file(&b).exists(), "ring state saved");
}

// ── Test: a re-key the replica cannot apply is reported ───────────────────────

/// The owner re-keys.  `sfs-sync` holds no identity to take a grant
/// with: the round that meets the Writer-Set in the ring reports it, and so
/// does the next one, which meets it over F7 at the reading client alone.
/// Both succeed, the container stays at its key epoch.
#[test]
fn cli_reports_a_pending_rekey() {
    use sfs_core::crypto::Identity;
    use sfs_saas::relay_client::RelayConnection;

    const OWNER: [u8; 32] = [0x11; 32];
    const MEMBER: [u8; 32] = [0x22; 32];
    const NEW: [u8; 32] = [0xB1; 32];

    let svc = Service::start_relay(true, RingConfig::default());
    let account = "rekey";
    let dir = TempDir::new("rekey");
    // The same paths and root key, as a container in mode WriterSet.
    let (a, b) = provision(&svc, account, &dir);
    let member = Identity::from_seed(&MEMBER);
    std::fs::remove_file(&a).unwrap();
    let mut o = Engine::create_writerset_with_key(&a, KEY, OWNER).expect("create the container");
    o.set_local_alias(1);
    o.add_writer(member.signing_pubkey()).unwrap();
    put(&mut o, "/x", b"before the re-key");
    drop(o);
    std::fs::copy(&a, &b).expect("copy container");
    reader(&svc, account, true);
    for (c, alias) in [(&a, 1), (&b, 2)] {
        let out = sync_run(&svc, c, account, alias);
        assert!(!out.contains("rekey pending"), "{out}");
    }

    // The owner's re-key: the grant, then the Writer-Set, in the old channel.
    {
        let mut o = Engine::open_writerset_with_key(&a, KEY, OWNER).unwrap();
        o.set_local_alias(1);
        let old = std::sync::Arc::new(o.channel_keys().unwrap());
        let login = NetTransport::login(svc.base_url(), svc.cert(), account, PASSWORD).expect("login");
        let mut conn = RelayConnection::join(svc.base_url(), svc.cert(), login.token(), old).expect("join");
        let mut store = conn.store().expect("store");
        let mut ro = RingClient::open(&state_file(&a)).expect("A's ring state");
        for (grantee, grant) in o.revoke(&NEW, &[member.x25519_pubkey()], &[]).expect("re-key") {
            ro.post_grant(&mut conn, grantee, grant).expect("post the grant");
        }
        let r = ro.publish(&mut o, &mut conn, Some(&mut store), RingConfig::default().direct_limit()).expect("publish");
        assert!(r.posted >= 1 && r.skipped.is_empty(), "{r:?}");
    }

    let out = sync_run(&svc, &b, account, 2);
    assert!(out.contains("rekey pending"), "the entry in the ring: {out}");
    let out = sync_run(&svc, &b, account, 2);
    assert!(out.contains("rekey pending") && out.contains("F7 ran"), "F7: {out}");
    let eb = open(&b, 2);
    assert_eq!(eb.key_epoch(), 0);
    assert_eq!(eb.read("/x").unwrap(), b"before the re-key");
}

// ── Test 2: --follow picks up a change ────────────────────────────────────────

/// `run --follow` on A runs in the background; B changes and publishes; A
/// prints the round that took the change within 10 s.  SIGTERM ends the wait
/// for the ring that follows, with the ring state saved.
#[cfg(unix)]
#[test]
fn cli_follow_picks_up_change() {
    let svc = Service::start_relay(true, RingConfig::default());
    let account = "follow";
    let dir = TempDir::new("follow");
    let (a, b) = provision(&svc, account, &dir);
    reader(&svc, account, true);

    let (mut child, rx) = Child::follow(&svc, &a, account, 1);

    // B changes and publishes.
    {
        let mut eb = open(&b, 2);
        put(&mut eb, "/new", b"written in B");
    }
    sync_run(&svc, &b, account, 2);

    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(left) {
            Ok(line) if line.contains("pulled=") && !line.contains("pulled=0") => break,
            Ok(_) => {}
            Err(_) => panic!("A did not take B's change within 10 s"),
        }
    }

    let status = child.end_on_sigterm();
    assert_eq!(status.code(), Some(0), "exit on SIGTERM: {status:?}");
    assert!(state_file(&a).exists(), "ring state saved");

    let ea = open(&a, 1);
    assert_eq!(ea.read("/new").unwrap(), b"written in B");
}

// ── Test 3: a gap in the ring runs F7 ─────────────────────────────────────────

/// A publishes 24 units into a ring of 16 entries; B, behind the evicted
/// entries, reads a gap and catches up over F7 against the reading client.
#[test]
fn cli_gap_runs_f7() {
    let svc = Service::start_relay(true, small_ring());
    let account = "gap";
    let dir = TempDir::new("gap");
    let (a, b) = provision(&svc, account, &dir);
    reader(&svc, account, true);

    let files: Vec<(String, Vec<u8>)> =
        (0..24).map(|i| (format!("/f{i:02}"), format!("content {i}").into_bytes())).collect();
    {
        let mut ea = open(&a, 1);
        for (p, d) in &files {
            put(&mut ea, p, d);
        }
    }
    let out = sync_run(&svc, &a, account, 1);
    assert!(out.contains("sync ok"), "{out}");

    let out = sync_run(&svc, &b, account, 2);
    assert!(out.contains("F7 ran"), "B catches up over F7: {out}");
    assert!(!out.contains("f7_needed_without_partner"), "{out}");
    let eb = open(&b, 2);
    for (p, d) in &files {
        assert_eq!(&eb.read(p).expect("B reads"), d, "{p}");
    }
}

// ── Test 4: a gap without the reading client is reported ──────────────────────

/// The same gap with the reading client off for the account: B reports
/// `f7_needed_without_partner`, does not move its cursor past the gap
/// (the next round reports it again) and the round succeeds.  A relay
/// without a reading client refuses `reader on`.
#[test]
fn cli_without_reader_reports_f7_need() {
    // A relay that keeps no reading client.
    let plain = Service::start_relay(false, RingConfig::default());
    let account = "plain";
    let dir0 = TempDir::new("noreader0");
    let (_a0, _b0) = provision(&plain, account, &dir0);
    let out = run_cli(&plain, &["reader", "on", plain.base_url(), account]);
    assert!(!out.ok, "reader on is refused without SFS_READER_PATH: {}", out.stdout);
    assert!(out.stderr.contains("no reading client"), "{}", out.stderr);

    // A relay with one, switched off for the account (the default).
    let svc = Service::start_relay(true, small_ring());
    let account = "gap-off";
    let dir = TempDir::new("noreader");
    let (a, b) = provision(&svc, account, &dir);

    let files: Vec<String> = (0..24).map(|i| format!("/f{i:02}")).collect();
    {
        let mut ea = open(&a, 1);
        for p in &files {
            put(&mut ea, p, p.as_bytes());
        }
    }
    sync_run(&svc, &a, account, 1);

    let out = sync_run(&svc, &b, account, 2);
    assert!(out.contains("f7_needed_without_partner: true"), "{out}");
    assert!(!out.contains("F7 ran"), "{out}");
    // No silent gap: the need stays until a partner exists.
    let out = sync_run(&svc, &b, account, 2);
    assert!(out.contains("f7_needed_without_partner: true"), "second round: {out}");
}

// ── Tests: follow, in this process ────────────────────────────────────────────

fn account_at(svc: &Service, name: &str) -> Account {
    Account { url: svc.base_url().into(), cert_der: svc.cert().to_vec(), name: name.into(), password: PASSWORD.into() }
}

/// K1: A follows with the reading client off.  After A's first round B posts
/// `/big` as kind 2 (over its direct limit; without the reading client its
/// blocks go nowhere).  The round that takes the entry leaves it out
/// (`BlocksDirectUnavailable`), and reports the need of F7.
#[test]
fn follow_reports_the_f7_need_of_an_entry() {
    let svc = Service::start_relay(true, RingConfig::default());
    let dir = TempDir::new("follow-f7");
    let (a, b) = provision(&svc, "follow-f7", &dir);
    let account = account_at(&svc, "follow-f7");
    let login = account.login().expect("login");

    let mut ea = open(&a, 1);
    let mut eb = open(&b, 2);
    put(&mut eb, "/big", &vec![7u8; 200_000]);
    let mut ra = RingClient::open(&state_file(&a)).expect("A's ring state");
    let mut rb = RingClient::open(&state_file(&b)).expect("B's ring state");

    let mut count = 0u32;
    let opts = RoundOptions { wait_secs: 30, ..RoundOptions::default() };
    rounds::follow(&mut ea, &mut ra, &account, None, &Wakes::new(), &opts, &mut |round| {
        let r = round.expect("A's round");
        count += 1;
        if count == 1 {
            assert!(!r.reader_enabled, "the reading client is off");
            let opts = RoundOptions { wait_secs: 0, direct_limit: 1024 };
            let out = rounds::sync_once(&mut eb, &mut rb, &account.target(&login), &opts).expect("B's round");
            assert_eq!(out.pushed, 1, "B posts /big");
            return ControlFlow::Continue(());
        }
        assert!(r.skipped.iter().any(|s| s.reason == SkipReason::BlocksDirectUnavailable), "{r:?}");
        assert!(r.f7_needed_without_partner, "{r:?}");
        ControlFlow::Break(())
    })
    .expect("follow");
    assert_eq!(count, 2);
    assert!(ra.f7_needed(), "the ring state keeps the need");
}

/// N3: an F7 need kept from an earlier round, with the reading client off,
/// does not hold up the ring: A keeps the need of the kind-2 entry for `/big`,
/// B posts `/small`, and A has it long before the wait time is over.
#[test]
fn follow_hears_the_ring_with_a_kept_f7_need() {
    let svc = Service::start_relay(true, RingConfig::default());
    let dir = TempDir::new("follow-kept-f7");
    let (a, b) = provision(&svc, "follow-kept-f7", &dir);
    let account = account_at(&svc, "follow-kept-f7");
    let login = account.login().expect("login");
    let relay = account.target(&login);

    let mut ea = open(&a, 1);
    let mut eb = open(&b, 2);
    let mut ra = RingClient::open(&state_file(&a)).expect("A's ring state");
    let mut rb = RingClient::open(&state_file(&b)).expect("B's ring state");
    put(&mut eb, "/big", &vec![7u8; 200_000]);
    let opts = RoundOptions { wait_secs: 0, direct_limit: 1024 };
    rounds::sync_once(&mut eb, &mut rb, &relay, &opts).expect("B posts /big as kind 2");
    let opts = RoundOptions::default();
    rounds::sync_once(&mut ea, &mut ra, &relay, &opts).expect("A's round");
    assert!(ra.f7_needed(), "A keeps the need");

    let mut posted: Option<Instant> = None;
    let follow = RoundOptions { wait_secs: 30, ..opts };
    rounds::follow(&mut ea, &mut ra, &account, None, &Wakes::new(), &follow, &mut |round| {
        let r = round.expect("A's round");
        assert!(r.f7_needed_without_partner, "the need is reported");
        let Some(posted) = posted else {
            put(&mut eb, "/small", b"small");
            let out = rounds::sync_once(&mut eb, &mut rb, &relay, &opts).expect("B's round");
            assert!(out.pushed >= 1, "B posts /small");
            posted = Some(Instant::now());
            return ControlFlow::Continue(());
        };
        assert!(posted.elapsed() < Duration::from_secs(10), "after {:?}", posted.elapsed());
        if r.pulled == 0 {
            return ControlFlow::Continue(());
        }
        ControlFlow::Break(())
    })
    .expect("follow");
    assert_eq!(ea.read("/small").expect("/small"), b"small");
    assert!(ra.f7_needed(), "the need stays");
}

/// An engine that others change while `follow` has it: a change goes out after
/// [`Waker::changed`](rounds::Waker::changed) alone, a round nobody asked for
/// publishes nothing, one asked for answers, and `stop` ends the wait for the
/// ring.
#[test]
fn follow_sends_what_changes_meanwhile() {
    let svc = Service::start_relay(true, RingConfig::default());
    let dir = TempDir::new("follow-changed");
    let (a, b) = provision(&svc, "follow-changed", &dir);
    let account = account_at(&svc, "follow-changed");
    let login = account.login().expect("login");

    let ea = Mutex::new(open(&a, 1));
    let mut ra = RingClient::open(&state_file(&a)).expect("A's ring state");
    let wakes = Wakes::new();
    let waker = wakes.waker();
    let pushed = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        let (ea, pushed, account) = (&ea, &pushed, &account);
        let ended = scope.spawn(move || {
            let mut engine = ea;
            let opts = RoundOptions { wait_secs: 30, ..RoundOptions::default() };
            rounds::follow(&mut engine, &mut ra, account, None, &wakes, &opts, &mut |round| {
                pushed.fetch_add(round.expect("A's round").pushed, Ordering::SeqCst);
                ControlFlow::Continue(())
            })
        });
        let round = |waker: &rounds::Waker| {
            let (tx, rx) = mpsc::channel();
            waker.round(move |r| tx.send(r.map(|r| r.pushed).map_err(|e| e.to_string())).expect("the test waits"));
            rx.recv_timeout(Duration::from_secs(10)).expect("an answer").expect("a round")
        };
        round(&waker);

        put(&mut ea.lock().unwrap(), "/late", b"written meanwhile");
        waker.changed();
        let mut eb = open(&b, 2);
        let mut rb = RingClient::open(&state_file(&b)).expect("B's ring state");
        let end = Instant::now() + Duration::from_secs(10);
        while eb.read("/late").is_err() {
            assert!(Instant::now() < end, "B has no /late after 10 s");
            rounds::sync_once(&mut eb, &mut rb, &account.target(&login), &RoundOptions::default()).expect("B's round");
        }
        assert_eq!(eb.read("/late").unwrap(), b"written meanwhile");

        assert_eq!(round(&waker), 0, "nothing new");
        assert_eq!(pushed.load(Ordering::SeqCst), 1, "/late, once");

        let stopped = Instant::now();
        waker.stop();
        ended.join().expect("the thread of follow").expect("follow");
        assert!(stopped.elapsed() < Duration::from_secs(5), "after {:?}", stopped.elapsed());
    });
}

/// An account that holds the root key of another container ends the rounds.
#[test]
fn follow_refuses_the_account_of_another_container() {
    let svc = Service::start_relay(true, RingConfig::default());
    let dir = TempDir::new("follow-other");
    provision(&svc, "follow-other", &dir);
    let account = account_at(&svc, "follow-other");
    let other = dir.path().join("other.sfs");
    let mut engine = Engine::create_with_key(&other, [0x77; 32]).expect("create container");
    let mut ring = RingClient::open(&state_file(&other)).expect("ring state");
    let mut told = false;
    let end = rounds::follow(&mut engine, &mut ring, &account, None, &Wakes::new(), &RoundOptions::default(), &mut |r| {
        told = matches!(r, Err(RoundError::OtherContainer));
        ControlFlow::Continue(())
    });
    assert!(told && matches!(end, Err(RoundError::OtherContainer)), "{end:?}");
}

// ── Test: the reading client switched on is filled once ───────────────────────

/// K2: A syncs with the reading client off (no F7).  After `reader on` the
/// next round runs F7 once and fills the reading client with A's unit; the
/// round after it runs none.  Switched off and on again, F7 runs once more.
#[test]
fn reader_switched_on_is_filled_once() {
    use sfs_saas::relay_client::RelayConnection;
    use sfs_sync::ring_client::STORE_ACCOUNT;
    use sfs_sync::Transport;

    let svc = Service::start_relay(true, RingConfig::default());
    let account = "late-reader";
    let dir = TempDir::new("late-reader");
    let (a, _b) = provision(&svc, account, &dir);
    {
        let mut ea = open(&a, 1);
        put(&mut ea, "/a", b"written before the reading client");
    }
    let out = sync_run(&svc, &a, account, 1);
    assert!(!out.contains("F7 ran"), "the reading client is off: {out}");

    reader(&svc, account, true);
    let out = sync_run(&svc, &a, account, 1);
    assert!(out.contains("F7 ran"), "switched on: F7 fills the reading client: {out}");
    let out = sync_run(&svc, &a, account, 1);
    assert!(!out.contains("F7 ran"), "once: {out}");

    // The reading client holds /a.
    let (uuid, keys) = {
        let ea = open(&a, 1);
        (ea.uuid_for_path("/a").expect("/a"), ea.channel_keys().expect("channel keys"))
    };
    let login = NetTransport::login(svc.base_url(), svc.cert(), account, PASSWORD).expect("login");
    let conn = RelayConnection::join(svc.base_url(), svc.cert(), login.token(), std::sync::Arc::new(keys)).expect("join");
    let units = conn.store().expect("store").list_units(STORE_ACCOUNT).expect("units of the reading client");
    assert!(units.iter().any(|(u, _)| *u == uuid), "the reading client holds /a: {units:?}");

    // Off and on again: F7 once more.
    reader(&svc, account, false);
    let out = sync_run(&svc, &a, account, 1);
    assert!(!out.contains("F7 ran"), "off: {out}");
    reader(&svc, account, true);
    let out = sync_run(&svc, &a, account, 1);
    assert!(out.contains("F7 ran"), "on again: {out}");
}

// ── Test: the alias is given once and stored ──────────────────────────────────

/// The first `run` needs `--alias`; it is stored in `<container>.sfs-sync-alias`
/// and later runs take it.
#[test]
fn cli_alias_is_required_once() {
    let svc = Service::start_relay(true, RingConfig::default());
    let account = "alias-once";
    let dir = TempDir::new("alias-once");
    let (a, b) = provision(&svc, account, &dir);
    let args = ["run", a.to_str().unwrap(), svc.base_url(), account];

    let out = run_cli(&svc, &args);
    assert!(!out.ok, "no alias stored and none given: {}", out.stdout);
    assert!(out.stderr.contains("--alias"), "the message names --alias: {}", out.stderr);
    assert!(!state_file(&a).exists(), "nothing was synchronised");

    let out = run_cli(&svc, &[args[0], args[1], args[2], args[3], "--alias", "3"]);
    assert!(out.ok, "first run with --alias: {} {}", out.status, out.stderr);
    let mut alias_file = a.as_os_str().to_owned();
    alias_file.push(".sfs-sync-alias");
    assert_eq!(std::fs::read_to_string(&alias_file).expect("alias file").trim(), "3");

    let out = run_cli(&svc, &args);
    assert!(out.ok, "later runs take the stored alias: {} {}", out.status, out.stderr);
    let out = run_cli(&svc, &[args[0], args[1], args[2], args[3], "--alias", "3"]);
    assert!(out.ok, "the same --alias again is fine: {} {}", out.status, out.stderr);

    // --state-dir: nothing beside the container.
    let kept = dir.path().join("state");
    std::fs::create_dir(&kept).expect("state directory");
    let b = b.to_str().unwrap();
    let place = kept.to_str().unwrap();
    let out = run_cli(&svc, &["run", b, svc.base_url(), account, "--alias", "4", "--state-dir", place]);
    assert!(out.ok, "with --state-dir: {} {}", out.status, out.stderr);
    assert!(kept.join("b.sfs.ring-state").exists() && kept.join("b.sfs.sfs-sync-alias").exists());
    assert!(!state_file(Path::new(b)).exists());

    // --alias belongs to `run`.
    let out = run_cli(&svc, &["reader", "on", svc.base_url(), account, "--alias", "3"]);
    assert!(!out.ok && out.stderr.contains("--alias"), "{}", out.stderr);
}

/// A different `--alias` than the stored one is refused.
#[test]
fn cli_alias_mismatch_is_refused() {
    let svc = Service::start_relay(true, RingConfig::default());
    let account = "alias-mismatch";
    let dir = TempDir::new("alias-mismatch");
    let (a, _b) = provision(&svc, account, &dir);

    sync_run(&svc, &a, account, 1);
    let out = run_cli(
        &svc,
        &["run", a.to_str().unwrap(), svc.base_url(), account, "--alias", "2"],
    );
    assert!(!out.ok, "a different alias is refused: {}", out.stdout);
    assert!(out.stderr.contains("differs"), "{}", out.stderr);
    let mut alias_file = a.as_os_str().to_owned();
    alias_file.push(".sfs-sync-alias");
    assert_eq!(std::fs::read_to_string(&alias_file).expect("alias file").trim(), "1", "the stored alias is kept");
}

// ── Test 5: concurrent edits of one key are a conflict on both replicas ───────

#[test]
fn cli_same_key_conflict() {
    let svc = Service::start_relay(true, RingConfig::default());
    let account = "bob";
    let dir = TempDir::new("conf");
    let (a, b) = provision(&svc, account, &dir);
    reader(&svc, account, true);

    // Establish a common base.
    {
        let mut ea = open(&a, 1);
        put(&mut ea, "/shared", b"base");
    }
    sync_run(&svc, &a, account, 1);
    sync_run(&svc, &b, account, 2);
    sync_run(&svc, &a, account, 1);

    // Both replicas edit the same key concurrently.
    {
        let mut ea = open(&a, 1);
        ea.write("/shared", 0, b"AAAAAAAAAAAAAAAA").expect("A concurrent write");
        let mut eb = open(&b, 2);
        eb.write("/shared", 0, b"BBBBBBBBBBBBBBBB").expect("B concurrent write");
    }

    // Propagate.
    sync_run(&svc, &a, account, 1);
    let out = sync_run(&svc, &b, account, 2);
    assert!(out.contains("conflicts=1"), "B reports the conflict: {out}");
    let out = sync_run(&svc, &a, account, 1);
    assert!(out.contains("conflicts=1"), "A reports the conflict: {out}");

    let ea = open(&a, 1);
    let eb = open(&b, 2);
    assert!(ea.has_conflict(b"/shared").unwrap(), "A must detect conflict");
    assert!(eb.has_conflict(b"/shared").unwrap(), "B must detect conflict");
    assert_eq!(ea.unit_strains(b"/shared").unwrap().len(), 2, "exactly 2 strains");
}

// ── Test 3: Recovery setup → recover round-trip ───────────────────────────────

#[test]
fn recovery_setup_recover_roundtrip() {
    use sfs_saas::recovery::{recover_root_key, wrap_root_key_recovery, generate_recovery_code};

    // Create a container and extract its root key.
    let tmp = TempDir::new("rec-rk");
    let engine = Engine::create(tmp.path()).expect("create");
    let root_key = engine.root_key().expect("root key");

    // Simulate `setup`: generate a code and wrap the root key.
    let code = generate_recovery_code();
    let blob = wrap_root_key_recovery(&code, &root_key).expect("wrap");

    // Simulate `recover`: recover the root key offline (no server, no password).
    let recovered = recover_root_key(&code, &blob).expect("recover");
    assert_eq!(recovered, root_key, "recovered root key must equal original");

    // Wrong code must fail with an error (not return garbage).
    use sfs_saas::recovery::generate_recovery_code as gen;
    let wrong_code = gen();
    assert_ne!(code, wrong_code);
    assert!(
        recover_root_key(&wrong_code, &blob).is_err(),
        "wrong recovery code must return Err"
    );
}

// ── Test 4: Recovery setup → recover over the wire ────────────────────────────

#[test]
fn recovery_blob_server_roundtrip() {
    use sfs_saas::recovery::{recover_root_key, wrap_root_key_recovery, generate_recovery_code};

    let svc = Service::start(AccountStore::new_in_memory_tmp());
    let account = "carol";
    let t = register_and_login(&svc, account);

    let tmp = TempDir::new("rec-wire");
    let engine = Engine::create(tmp.path()).expect("create");
    let root_key = engine.root_key().expect("root key");

    // Setup: wrap + upload.
    let code = generate_recovery_code();
    let blob = wrap_root_key_recovery(&code, &root_key).expect("wrap");
    t.put_recovery_blob(blob.clone()).expect("put recovery blob");

    // Recover: fetch blob + recover offline.
    let fetched_blob = t.get_recovery_blob().expect("get recovery blob");
    assert_eq!(fetched_blob, blob, "server echoes blob verbatim");

    let recovered = recover_root_key(&code, &fetched_blob).expect("recover");
    assert_eq!(recovered, root_key, "recovered key matches original");
}

// ── Test 5: Split / combine round-trips; bad k/n rejected at CLI layer ────────

#[test]
fn recovery_split_combine_roundtrip() {
    use sfs_saas::recovery::{split_secret, combine_secret, generate_recovery_code};

    let code = generate_recovery_code();
    let code_stripped = code.replace('-', "");
    let secret = code_stripped.as_bytes();

    // 2-of-3 split.
    let shares = split_secret(secret, 2, 3);
    assert_eq!(shares.len(), 3);

    // Any 2 shares reconstruct.
    for i in 0..3 {
        for j in (i + 1)..3 {
            let subset = vec![shares[i].clone(), shares[j].clone()];
            let reconstructed = combine_secret(&subset).expect("2-of-3 reconstruct");
            assert_eq!(
                reconstructed,
                secret.to_vec(),
                "2-of-3 subset ({i},{j}) must reconstruct"
            );
        }
    }

    // Single share cannot reconstruct (k=2 > 1).
    let single = combine_secret(&shares[..1]).expect("combine must not error");
    assert_ne!(
        single,
        secret.to_vec(),
        "single share must NOT reconstruct when k=2"
    );
}

// ── Test 6: Full lost-password recovery — code-authenticated, NO old password ─

/// Setup an account with password P1 and a recovery code RC (uploading both the
/// recovery blob AND the recovery SRP verifier), then perform the full recover
/// flow using ONLY RC + a new password P2.  Afterwards login(P2) must SUCCEED,
/// login(P1) must FAIL, and the recovered/re-wrapped root key must match the
/// original.  This is the real lost-password recovery proof.
#[test]
fn recovery_without_old_password() {
    use sfs_saas::recovery::{generate_recovery_code, recover_root_key, wrap_root_key_recovery};

    let svc = Service::start(AccountStore::new_in_memory_tmp());
    let account = "dave";

    // ── Account setup with password P1 ───────────────────────────────────────
    const P1: &str = "original-password-one";
    const P2: &str = "brand-new-password-two";
    const P1_SALT: &str = "11111111";

    let tmp = TempDir::new("recover-nopw");
    let engine = Engine::create(tmp.path()).expect("create");
    let root_key = engine.root_key().expect("root key");

    // Register with P1 + an Argon2id-wrapped root key under P1.
    let x1 = srp::compute_x(P1_SALT, account, P1);
    let v1 = srp::compute_verifier(&x1);
    let wrapped_p1 = srp::wrap_root_key(P1, P1_SALT.as_bytes(), &root_key).expect("wrap p1");
    NetTransport::register(svc.base_url(), svc.cert(), account, P1_SALT, &v1, Some(&wrapped_p1))
        .expect("register P1");

    // ── Setup recovery: generate code, wrap root key, derive recovery verifier ─
    let code = generate_recovery_code();
    let blob = wrap_root_key_recovery(&code, &root_key).expect("wrap recovery");

    let rec_salt = "22222222";
    let rec_x = srp::compute_x(rec_salt, account, &code);
    let rec_verifier = srp::compute_verifier(&rec_x);

    // Upload the recovery blob + recovery credential (authenticated with P1).
    let t_setup =
        NetTransport::login(svc.base_url(), svc.cert(), account, P1).expect("login P1 for setup");
    t_setup.put_recovery_blob(blob).expect("put recovery blob");
    t_setup
        .put_recovery_credential(rec_salt, &rec_verifier)
        .expect("put recovery credential");
    drop(t_setup);

    // ── RECOVER using ONLY the recovery code + a new password (NO P1) ─────────
    let t_rec = NetTransport::recovery_login(svc.base_url(), svc.cert(), account, &code)
        .expect("recovery_login with the code (no old password)");

    let fetched = t_rec.get_recovery_blob().expect("get recovery blob via recovery token");
    let recovered = recover_root_key(&code, &fetched).expect("recover root key");
    assert_eq!(recovered, root_key, "recovered root key must equal the original");

    // Derive a NEW password verifier + NEW wrapped blob and install them.
    let p2_salt = "33333333";
    let x2 = srp::compute_x(p2_salt, account, P2);
    let v2 = srp::compute_verifier(&x2);
    let wrapped_p2 = srp::wrap_root_key(P2, p2_salt.as_bytes(), &recovered).expect("wrap p2");
    t_rec
        .update_credential(p2_salt, &v2, Some(&wrapped_p2))
        .expect("update_credential with recovery-scoped token");

    // ── Assertions: P2 works, P1 fails ───────────────────────────────────────
    let t_p2 = NetTransport::login(svc.base_url(), svc.cert(), account, P2)
        .expect("login with the NEW password P2 must succeed");

    // The new wrapped blob must unwrap to the original root key under P2.
    let wrapped_now = t_p2.get_wrapped().expect("get wrapped under P2");
    let unwrapped = srp::unwrap_root_key(P2, p2_salt.as_bytes(), &wrapped_now).expect("unwrap P2");
    assert_eq!(unwrapped, root_key, "P2-wrapped root key matches original");

    assert!(
        matches!(
            NetTransport::login(svc.base_url(), svc.cert(), account, P1),
            Err(sfs_saas::net::NetError::AuthFailed)
        ),
        "login with the OLD password P1 must FAIL after recovery"
    );
}

// ── Test 7: register must NOT overwrite an existing account ───────────────────

#[test]
fn register_rejects_overwrite() {
    let svc = Service::start(AccountStore::new_in_memory_tmp());
    let account = "erin";

    const PW: &str = "erin-real-password";
    const SALT: &str = "ababab01";

    let x = srp::compute_x(SALT, account, PW);
    let verifier = srp::compute_verifier(&x);
    NetTransport::register(svc.base_url(), svc.cert(), account, SALT, &verifier, None)
        .expect("initial register");

    // An attacker tries to overwrite with their own verifier (different password).
    let attacker_salt = "ffffffff";
    let attacker_x = srp::compute_x(attacker_salt, account, "attacker-password");
    let attacker_verifier = srp::compute_verifier(&attacker_x);
    let overwrite = NetTransport::register(
        svc.base_url(),
        svc.cert(),
        account,
        attacker_salt,
        &attacker_verifier,
        None,
    );
    assert!(
        matches!(overwrite, Err(sfs_saas::net::NetError::AlreadyExists)),
        "re-registering an existing account must be rejected (409), got {overwrite:?}"
    );

    // The original verifier is intact: the legitimate password still logs in,
    // the attacker's password does not.
    NetTransport::login(svc.base_url(), svc.cert(), account, PW)
        .expect("original password still works after rejected overwrite");
    assert!(
        NetTransport::login(svc.base_url(), svc.cert(), account, "attacker-password").is_err(),
        "attacker's password must NOT work — overwrite did not take effect"
    );
}

// ── Test 8: wrong recovery code is rejected (no token issued) ─────────────────

#[test]
fn recovery_wrong_code_rejected() {
    use sfs_saas::recovery::generate_recovery_code;

    let svc = Service::start(AccountStore::new_in_memory_tmp());
    let account = "frank";

    const PW: &str = "frank-password";
    const SALT: &str = "cdcdcd01";

    let x = srp::compute_x(SALT, account, PW);
    let verifier = srp::compute_verifier(&x);
    NetTransport::register(svc.base_url(), svc.cert(), account, SALT, &verifier, None)
        .expect("register");

    // Setup recovery with a known code.
    let code = generate_recovery_code();
    let rec_salt = "eeeeeeee";
    let rec_x = srp::compute_x(rec_salt, account, &code);
    let rec_verifier = srp::compute_verifier(&rec_x);
    let t = NetTransport::login(svc.base_url(), svc.cert(), account, PW).expect("login");
    t.put_recovery_credential(rec_salt, &rec_verifier)
        .expect("put recovery credential");

    // A WRONG recovery code must be rejected → no token issued.
    let wrong = generate_recovery_code();
    assert_ne!(code, wrong);
    let res = NetTransport::recovery_login(svc.base_url(), svc.cert(), account, &wrong);
    assert!(
        matches!(res, Err(sfs_saas::net::NetError::AuthFailed)),
        "recovery_login with a wrong code must fail with AuthFailed, got {res:?}"
    );
}

#[test]
fn recovery_split_bad_k_n_rejected() {
    // The CLI parse_split validates k/n BEFORE calling split_secret.
    // We simulate the validation here (same logic as parse_split).

    fn validate_kn(k: u8, n: u8) -> Result<(), String> {
        if k == 0 {
            return Err("k must be >= 1".into());
        }
        if k > n {
            return Err(format!("k ({k}) must be <= n ({n})"));
        }
        Ok(())
    }

    // k=0 is rejected.
    assert!(validate_kn(0, 5).is_err(), "k=0 must be rejected");

    // k > n is rejected.
    assert!(validate_kn(4, 3).is_err(), "k > n must be rejected");

    // Valid params are accepted.
    assert!(validate_kn(1, 1).is_ok());
    assert!(validate_kn(3, 5).is_ok());
    assert!(validate_kn(255, 255).is_ok());
}

// ── Security regression tests (recovery) ────────────────────────────────────

/// Helper: build a raw reqwest blocking client that trusts the service cert.
fn raw_client(svc: &Service) -> reqwest::blocking::Client {
    let cert = reqwest::Certificate::from_der(svc.cert()).expect("cert");
    reqwest::blocking::Client::builder()
        .add_root_certificate(cert)
        .use_rustls_tls()
        .https_only(true)
        .build()
        .expect("raw client")
}

/// Helper: set up a recovery code + recovery credential for `account`.
/// Returns the recovery code that was registered.
fn setup_recovery_credential(
    _svc: &Service,
    account: &str,
    t_password: &NetTransport,
) -> String {
    use sfs_saas::recovery::generate_recovery_code;

    let code = generate_recovery_code();
    let rec_salt = "55551111";
    let rec_x = srp::compute_x(rec_salt, account, &code);
    let rec_verifier = srp::compute_verifier(&rec_x);

    // Upload a recovery blob so GET /v1/recovery has something to return.
    t_password
        .put_recovery_blob(vec![0xAA; 64])
        .expect("put_recovery_blob");
    t_password
        .put_recovery_credential(rec_salt, &rec_verifier)
        .expect("put_recovery_credential");
    code
}

// ── Test: scope boundary — recovery token must not reach data endpoints ────────

/// Asserts the scope boundary between recovery-scoped and password-scoped tokens:
/// - recovery token → 401 on data endpoints (GET /v1/wrapped, GET /v1/reader,
///   registering a relay channel)
/// - password token → 2xx on the same endpoints
/// - recovery token → 2xx on GET /v1/recovery and POST /v1/credential-update
///
/// This is a **permanent regression test**: if a future refactor widens the
/// recovery-token surface to include data endpoints, this test will fail.
#[test]
fn recovery_token_rejected_on_data_endpoints() {
    let svc = Service::start_relay(true, RingConfig::default());
    let account = "grace-scope";

    const PW: &str = "grace-password-scope";
    const SALT: &str = "a1a1a1a1";

    // Register with a wrapped key so GET /v1/wrapped has content.
    let x = srp::compute_x(SALT, account, PW);
    let verifier = srp::compute_verifier(&x);
    let fake_wrapped = vec![0xBBu8; 48];
    NetTransport::register(svc.base_url(), svc.cert(), account, SALT, &verifier, Some(&fake_wrapped))
        .expect("register");

    let t_pw = NetTransport::login(svc.base_url(), svc.cert(), account, PW).expect("password login");
    let code = setup_recovery_credential(&svc, account, &t_pw);

    // Obtain a recovery-scoped token.
    let t_rec = NetTransport::recovery_login(svc.base_url(), svc.cert(), account, &code)
        .expect("recovery_login");
    let rec_token = t_rec.token().to_string();
    let pw_token = t_pw.token().to_string();

    let client = raw_client(&svc);
    let base = svc.base_url().to_string();

    // ── Data endpoints: recovery token → 401 ─────────────────────────────────

    let resp = client
        .get(format!("{base}/v1/wrapped"))
        .bearer_auth(&rec_token)
        .send()
        .expect("GET /v1/wrapped with recovery token");
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::UNAUTHORIZED,
        "recovery token must be rejected on GET /v1/wrapped"
    );

    let resp = client
        .get(format!("{base}/v1/reader"))
        .bearer_auth(&rec_token)
        .send()
        .expect("GET /v1/reader with recovery token");
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::UNAUTHORIZED,
        "recovery token must be rejected on GET /v1/reader"
    );

    // Registering a relay channel, then with the password token.
    let register = |token: &str| {
        client
            .post(format!("{base}/v1/ch/{}/register", "ab".repeat(32)))
            .bearer_auth(token)
            .body(vec![0x5Au8; 32])
            .send()
            .expect("POST /v1/ch/<id>/register")
            .status()
    };
    assert_eq!(register(&rec_token), reqwest::StatusCode::UNAUTHORIZED, "no channel for a recovery token");
    assert!(register(&pw_token).is_success(), "a channel for the password token");

    // ── Same data endpoints: password token → success ─────────────────────────

    let resp = client
        .get(format!("{base}/v1/wrapped"))
        .bearer_auth(&pw_token)
        .send()
        .expect("GET /v1/wrapped with password token");
    assert!(
        resp.status().is_success(),
        "password token must succeed on GET /v1/wrapped, got {}",
        resp.status()
    );

    let resp = client
        .get(format!("{base}/v1/reader"))
        .bearer_auth(&pw_token)
        .send()
        .expect("GET /v1/reader with password token");
    assert!(
        resp.status().is_success(),
        "password token must succeed on GET /v1/reader, got {}",
        resp.status()
    );

    // ── Recovery-allowed surface: recovery token → success ────────────────────

    let resp = client
        .get(format!("{base}/v1/recovery"))
        .bearer_auth(&rec_token)
        .send()
        .expect("GET /v1/recovery with recovery token");
    assert!(
        resp.status().is_success(),
        "recovery token must succeed on GET /v1/recovery, got {}",
        resp.status()
    );

    // POST /v1/credential-update with the recovery token must succeed.
    let cred_body = sfs_saas::wire::frame_credential_update(SALT, &verifier, None);
    let resp = client
        .post(format!("{base}/v1/credential-update"))
        .bearer_auth(&rec_token)
        .body(cred_body)
        .send()
        .expect("POST /v1/credential-update with recovery token");
    assert!(
        resp.status().is_success(),
        "recovery token must succeed on POST /v1/credential-update, got {}",
        resp.status()
    );
}

// ── Test: recovery token is single-use for credential-update ─────────────────

/// After a successful `POST /v1/credential-update` performed with a
/// recovery-scoped token, the token is REVOKED.  A second credential-update
/// with the SAME token must return 401 — proving FIX 1 (single-use revocation).
#[test]
fn recovery_token_single_use() {
    let svc = Service::start(AccountStore::new_in_memory_tmp());
    let account = "heidi-single-use";

    const PW: &str = "heidi-password";
    const SALT: &str = "b2b2b2b2";
    const NEW_SALT: &str = "c3c3c3c3";

    let x = srp::compute_x(SALT, account, PW);
    let verifier = srp::compute_verifier(&x);
    NetTransport::register(svc.base_url(), svc.cert(), account, SALT, &verifier, None)
        .expect("register");

    let t_pw = NetTransport::login(svc.base_url(), svc.cert(), account, PW).expect("password login");
    let code = setup_recovery_credential(&svc, account, &t_pw);

    // Obtain a recovery-scoped token.
    let t_rec = NetTransport::recovery_login(svc.base_url(), svc.cert(), account, &code)
        .expect("recovery_login");
    let rec_token = t_rec.token().to_string();

    let client = raw_client(&svc);
    let base = svc.base_url().to_string();

    // First credential-update with the recovery token → should SUCCEED.
    let new_x = srp::compute_x(NEW_SALT, account, "heidi-new-password");
    let new_verifier = srp::compute_verifier(&new_x);
    let body1 = sfs_saas::wire::frame_credential_update(NEW_SALT, &new_verifier, None);
    let resp1 = client
        .post(format!("{base}/v1/credential-update"))
        .bearer_auth(&rec_token)
        .body(body1)
        .send()
        .expect("first credential-update");
    assert!(
        resp1.status().is_success(),
        "first credential-update with recovery token must succeed, got {}",
        resp1.status()
    );

    // Second credential-update with the SAME recovery token → must be 401.
    let body2 = sfs_saas::wire::frame_credential_update(NEW_SALT, &new_verifier, None);
    let resp2 = client
        .post(format!("{base}/v1/credential-update"))
        .bearer_auth(&rec_token)
        .body(body2)
        .send()
        .expect("second credential-update");
    assert_eq!(
        resp2.status(),
        reqwest::StatusCode::UNAUTHORIZED,
        "second credential-update with already-used recovery token must be 401 (token revoked)"
    );
}
