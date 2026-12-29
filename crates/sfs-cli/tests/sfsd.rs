//! `sfsd` as a process: clients over its socket, the sync over a relay in this
//! process, and its end.

#![cfg(unix)]

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use sfs_core::Engine;
use sfs_saas::account::AccountStore;
use sfs_saas::net::NetTransport;
use sfs_saas::rounds::{self, Account, ReplicaFiles, RoundOptions};
use sfs_saas::server::{self, ServerHandle};
use sfs_saas::srp;
use tempfile::TempDir;

const KEY: [u8; 32] = [0x5A; 32];
const PASSWORD: &str = "correct horse battery staple";
/// Longest wait for something that takes a second.
const SOON: Duration = Duration::from_secs(15);

// ── The relay ────────────────────────────────────────────────────────────────

struct Relay {
    rt: tokio::runtime::Runtime,
    handle: Option<ServerHandle>,
}

impl Relay {
    /// A relay with one account, which holds `key` as `sfs-sync init` leaves it.
    fn start(name: &str, key: &[u8; 32]) -> (Relay, Account) {
        let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("runtime");
        let made = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()]).expect("certificate");
        let (cert_der, key_der) = (made.cert.der().to_vec(), made.key_pair.serialize_der());
        let accounts = AccountStore::new_in_memory_tmp();
        let handle = rt.block_on(server::serve_tls(accounts, cert_der.clone(), key_der)).expect("relay");
        let url = handle.base_url.clone();

        let salt = "a1b2c3d4";
        let verifier = srp::compute_verifier(&srp::compute_x(salt, name, PASSWORD));
        let wrapped = srp::wrap_root_key_envelope(PASSWORD, &[7; 16], key).expect("wrap");
        NetTransport::register(&url, &cert_der, name, salt, &verifier, Some(&wrapped)).expect("register");
        let account = Account { url, cert_der, name: name.into(), password: PASSWORD.into() };
        (Relay { rt, handle: Some(handle) }, account)
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            self.rt.block_on(handle.shutdown());
        }
    }
}

// ── The daemon ───────────────────────────────────────────────────────────────

struct Daemon {
    child: Child,
    socket: PathBuf,
}

fn command(dir: &Path, container: &Path, more: &[&str]) -> (Command, PathBuf) {
    let (key, socket) = (dir.join("key"), dir.join("s"));
    std::fs::write(&key, KEY).expect("key file");
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_sfsd"));
    cmd.arg("--socket").arg(&socket).arg("--container").arg(container).arg("--key-file").arg(&key).args(more);
    cmd.env_remove("LISTEN_FDS");
    (cmd, socket)
}

impl Daemon {
    /// `sfsd` on `container` with these further arguments, once it answers.
    fn start(dir: &Path, container: &Path, more: &[&str], cert_der: &[u8]) -> Daemon {
        let (mut cmd, socket) = command(dir, container, more);
        cmd.env("SFS_RELAY_PASSWORD", PASSWORD).env("SFS_CERT_DER_B64", base64(cert_der));
        let mut daemon = Daemon { child: cmd.spawn().expect("sfsd"), socket };
        let end = Instant::now() + SOON;
        while UnixStream::connect(&daemon.socket).is_err() {
            assert!(daemon.child.try_wait().expect("sfsd").is_none(), "sfsd ended");
            assert!(Instant::now() < end, "sfsd does not answer");
            std::thread::sleep(Duration::from_millis(20));
        }
        daemon
    }

    fn ask(&self, request: &str) -> String {
        let mut stream = UnixStream::connect(&self.socket).expect("connect");
        stream.set_read_timeout(Some(SOON)).expect("timeout");
        writeln!(stream, "{request}").expect("request");
        let mut answer = String::new();
        BufReader::new(stream).read_line(&mut answer).expect("answer");
        answer.trim_end().to_string()
    }

    fn write(&self, path: &str, data: &[u8]) {
        let answer = self.ask(&format!("WRITE {path} 0 {}", hex::encode(data)));
        assert_eq!(answer, format!("OK written {}", data.len()));
    }

    /// SIGTERM; its exit code.
    fn end(mut self) -> Option<i32> {
        let sent = Command::new("kill").args(["-TERM", &self.child.id().to_string()]).status().expect("kill");
        assert!(sent.success());
        let end = Instant::now() + SOON;
        loop {
            if let Some(status) = self.child.try_wait().expect("sfsd") {
                return status.code();
            }
            assert!(Instant::now() < end, "sfsd does not end on SIGTERM");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn base64(bytes: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in bytes.chunks(3) {
        let n = c.iter().fold(0, |n, b| n << 8 | u32::from(*b)) << (8 * (3 - c.len()));
        out.extend((0..=c.len()).map(|i| T[(n >> (18 - 6 * i)) as usize & 63] as char));
    }
    out
}

fn container(dir: &Path, name: &str) -> PathBuf {
    let path = dir.join(name);
    drop(Engine::create_with_key(&path, KEY).expect("container"));
    path
}

fn eventually(what: &str, mut there: impl FnMut() -> bool) {
    let end = Instant::now() + SOON;
    while !there() {
        assert!(Instant::now() < end, "{what}: not within {SOON:?}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

// ── Tests ────────────────────────────────────────────────────────────────────

/// What a client writes reaches another replica, what that one writes is there
/// for the clients, neither with a request.  `SYNC` runs a round.
#[test]
fn a_served_container_stays_in_step_over_the_relay() {
    let dir = TempDir::new().unwrap();
    let (_relay, account) = Relay::start("alice", &KEY);
    let a = container(dir.path(), "a.sfs");
    let b = dir.path().join("b.sfs");
    std::fs::copy(&a, &b).unwrap();
    let state = dir.path().join("state");
    std::fs::create_dir(&state).unwrap();

    let args = ["--relay", &account.url, "--account", "alice", "--alias", "1", "--state-dir", state.to_str().unwrap()];
    let daemon = Daemon::start(dir.path(), &a, &args, &account.cert_der);
    let info = daemon.ask("INFO");
    assert!(info.contains("alias=1") && info.ends_with("sync=relay"), "{info}");

    let mut eb = Engine::open_with_key(&b, KEY).unwrap();
    eb.set_local_alias(2);
    let mut ring = ReplicaFiles::new(&b, None).unwrap().ring_client().unwrap();
    let login = account.login().expect("login");
    let mut round = |eb: &mut Engine| {
        rounds::sync_once(eb, &mut ring, &account.target(&login), &RoundOptions::default()).expect("B's round");
    };

    daemon.write("/from-a", b"written through the daemon");
    eventually("B has /from-a", || {
        round(&mut eb);
        eb.read("/from-a").is_ok_and(|d| d == b"written through the daemon")
    });

    eb.create_unit("/from-b").unwrap();
    eb.write("/from-b", 0, b"written in B").unwrap();
    round(&mut eb);
    let wanted = format!("OK 12 {}", hex::encode("written in B"));
    eventually("the daemon has /from-b", || daemon.ask("READ /from-b") == wanted);

    let answer = daemon.ask("SYNC");
    assert!(answer.starts_with("OK sync ok  pushed=0 pulled=0"), "{answer}");

    assert_eq!(daemon.end(), Some(0));
    assert!(state.join("a.sfs.ring-state").exists() && state.join("a.sfs.sfs-sync-alias").exists());
    let ea = Engine::open_with_key(&a, KEY).expect("nobody has the container");
    assert_eq!(ea.read("/from-b").unwrap(), b"written in B");

    // The alias is stored: a second start goes without.
    let args = ["--relay", &account.url, "--account", "alice", "--state-dir", state.to_str().unwrap()];
    drop(ea);
    let daemon = Daemon::start(dir.path(), &a, &args, &account.cert_der);
    assert!(daemon.ask("INFO").contains("alias=1"));
}

/// Clients are served without the relay, and `SYNC` names the cause.  Nothing
/// listens on port 1.
#[test]
fn serves_without_its_relay() {
    let dir = TempDir::new().unwrap();
    let a = container(dir.path(), "a.sfs");
    let made = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()]).unwrap();
    let args = ["--relay", "https://127.0.0.1:1", "--account", "alice", "--alias", "1"];
    let daemon = Daemon::start(dir.path(), &a, &args, made.cert.der());
    daemon.write("/f", b"one");
    assert_eq!(daemon.ask("READ /f"), "OK 3 6f6e65");
    let answer = daemon.ask("SYNC");
    assert!(answer.starts_with("ERR login"), "{answer}");
    assert_eq!(daemon.end(), Some(0));
}

/// The account of another container: no sync, and the clients go on.
#[test]
fn does_not_sync_with_the_account_of_another_container() {
    let dir = TempDir::new().unwrap();
    let (_relay, account) = Relay::start("bob", &[0x77; 32]);
    let a = container(dir.path(), "a.sfs");
    let args = ["--relay", &account.url, "--account", "bob", "--alias", "1"];
    let daemon = Daemon::start(dir.path(), &a, &args, &account.cert_der);
    let answer = daemon.ask("SYNC");
    assert!(answer.starts_with("ERR "), "{answer}");
    eventually("the end of the sync", || daemon.ask("SYNC").starts_with("ERR the sync over the relay has ended"));
    daemon.write("/f", b"one");
}

/// SIGTERM leaves the list of free blocks: the next session writes there.
#[test]
fn sigterm_closes_the_container() {
    let dir = TempDir::new().unwrap();
    let a = container(dir.path(), "a.sfs");
    let daemon = Daemon::start(dir.path(), &a, &[], &[]);
    for round in 0..8u8 {
        daemon.write("/f", &[round; 9000]);
    }
    assert!(daemon.ask("SYNC").starts_with("OK no sync"));
    assert_eq!(daemon.end(), Some(0));
    let engine = Engine::open_with_key(&a, KEY).expect("container");
    assert_eq!(engine.read("/f").unwrap(), [7; 9000]);
    assert!(engine.alloc_freed_bytes() > engine.alloc_freed_tail_bytes(), "free blocks of the last session");
}

#[test]
fn refuses_what_does_not_fit() {
    let dir = TempDir::new().unwrap();
    let a = container(dir.path(), "a.sfs");
    let url = "https://127.0.0.1:1";
    for (args, why) in [
        (&["--relay", url, "--account", "x", "--mirror", "/m"][..], "exclude"),
        (&["--relay", url][..], "--account"),
        (&["--relay", url, "--account", "x", "--alias", "1"][..], "SFS_RELAY_PASSWORD"),
    ] {
        let (mut cmd, socket) = command(dir.path(), &a, args);
        cmd.env_remove("SFS_RELAY_PASSWORD").stderr(Stdio::piped());
        let out = cmd.output().expect("sfsd");
        let text = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success() && text.contains(why), "{args:?}: {text}");
        assert!(!socket.exists());
    }
}
