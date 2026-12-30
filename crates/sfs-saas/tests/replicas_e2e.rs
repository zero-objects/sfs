//! SaaS peering, Part B: replicas of one container that bring each other up to
//! date over a relay without a reading client, with the rounds of
//! `sfs_saas::rounds` and real connections.
//!
//! - a change sent direct, over the direct limit, reaches a following replica;
//! - a single round behind an evicted ring takes what it lacks from a following
//!   replica;
//! - a single round stays until a following replica has what it sent without its
//!   blocks, also when that one is slow;
//! - after a restart of the relay two following replicas agree again, and the ring
//!   goes on between them.

#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::ops::ControlFlow;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use sfs_core::Engine;
use sfs_saas::account::AccountStore;
use sfs_saas::config::{RateLimiterConfig, RingConfig, RuntimeOptions};
use sfs_saas::net::NetTransport;
use sfs_saas::rounds::{self, Account, RoundOptions, SyncRoundResult, Waker, Wakes};
use sfs_saas::server::{self, CombinedHandle};
use sfs_saas::srp;
use sfs_sync::{EngineAccess, RingClient};
use tempfile::TempDir;

const KEY: [u8; 32] = [0x5A; 32];
const NAME: &str = "acct";
const PASSWORD: &str = "correct horse battery staple";

/// A relay that can be stopped and started again at its address.
struct Relay {
    runtime: tokio::runtime::Runtime,
    handle: Option<CombinedHandle>,
    addr: SocketAddr,
    cert: (Vec<u8>, Vec<u8>),
    ring: RingConfig,
    dir: TempDir,
}

impl Relay {
    /// Start one with the account [`NAME`].
    fn start(ring: RingConfig) -> Relay {
        let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("runtime");
        let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).expect("certificate");
        let mut relay = Relay {
            runtime,
            handle: None,
            addr: "127.0.0.1:0".parse().unwrap(),
            cert: (cert.cert.der().to_vec(), cert.key_pair.serialize_der()),
            ring,
            dir: TempDir::new().unwrap(),
        };
        relay.up();
        let verifier = srp::compute_verifier(&srp::compute_x("a0a0a0a0", NAME, PASSWORD));
        NetTransport::register(&relay.url(), &relay.cert.0, NAME, "a0a0a0a0", &verifier, None).expect("register");
        relay
    }

    fn up(&mut self) {
        // Every round asks; the tests ask often.
        let rate = RateLimiterConfig { auth_per_min: 6000.0, auth_burst: 2000, ..RateLimiterConfig::default() };
        let end = Instant::now() + Duration::from_secs(20);
        let handle = loop {
            let accounts = AccountStore::open_none(&self.dir.path().join("accounts")).expect("accounts");
            let runtime = RuntimeOptions { ring: self.ring, ..RuntimeOptions::default() };
            let (cert, key) = self.cert.clone();
            let serve = server::serve_direct(accounts, vec![cert], key, 3600, self.addr, rate.clone(), runtime);
            match self.runtime.block_on(serve) {
                Ok(handle) => break handle,
                // The last connections of the relay before this one still end.
                Err(e) if e.kind() == std::io::ErrorKind::AddrInUse && Instant::now() < end => {
                    std::thread::sleep(Duration::from_millis(100));
                }
                Err(e) => panic!("relay: {e}"),
            }
        };
        self.addr = handle.addr;
        self.handle = Some(handle);
    }

    fn down(&mut self) {
        if let Some(handle) = self.handle.take() {
            handle.checkpoint().expect("checkpoint");
            self.runtime.block_on(handle.shutdown());
        }
    }

    fn url(&self) -> String {
        format!("https://{}", self.addr)
    }

    fn account(&self) -> Account {
        Account { url: self.url(), cert_der: self.cert.0.clone(), name: NAME.into(), password: PASSWORD.into() }
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.down();
    }
}

fn replica(dir: &Path, name: &str, alias: u16) -> (Engine, RingClient) {
    let mut engine = Engine::create_with_key(&dir.join(format!("{name}.sfs")), KEY).expect("container");
    engine.set_local_alias(alias);
    (engine, RingClient::open(&dir.join(format!("{name}.ring"))).expect("ring state"))
}

/// An engine that takes `pause` for each step.
struct Slow<'a> {
    engine: &'a Mutex<Engine>,
    pause: Duration,
}

impl EngineAccess for Slow<'_> {
    type Guard<'a>
        = MutexGuard<'a, Engine>
    where
        Self: 'a;

    fn engine(&mut self) -> MutexGuard<'_, Engine> {
        std::thread::sleep(self.pause);
        self.engine.lock().unwrap()
    }
}

/// A replica that runs `rounds::follow` on a thread of its own.
struct Follower {
    engine: Arc<Mutex<Engine>>,
    waker: Waker,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Follower {
    fn start(dir: &Path, name: &'static str, alias: u16, relay: &Relay, direct_limit: u64) -> Follower {
        Follower::slow(dir, name, alias, relay, direct_limit, Duration::ZERO)
    }

    /// One that takes `pause` for each step with its engine.
    fn slow(dir: &Path, name: &'static str, alias: u16, relay: &Relay, direct_limit: u64, pause: Duration) -> Follower {
        let (engine, mut ring) = replica(dir, name, alias);
        let engine = Arc::new(Mutex::new(engine));
        let (wakes, account, shared) = (Wakes::new(), relay.account(), Arc::clone(&engine));
        let waker = wakes.waker();
        let thread = std::thread::spawn(move || {
            let opts = RoundOptions { wait_secs: 30, direct_limit };
            let mut engine = Slow { engine: &shared, pause };
            rounds::follow(&mut engine, &mut ring, &account, None, &wakes, &opts, &mut |round| {
                match round {
                    Ok(r) if r.is_quiet() => {}
                    Ok(r) => println!("{name}: {:?}", r.lines(name)),
                    Err(e) => println!("{name}: {e}"),
                }
                ControlFlow::Continue(())
            })
            .expect("follow");
        });
        let follower = Follower { engine, waker, thread: Some(thread) };
        follower.round();
        follower
    }

    /// A round now; its end.
    fn round(&self) {
        let (tx, rx) = std::sync::mpsc::channel();
        self.waker.round(move |r| drop(tx.send(r.map(|_| ()).map_err(|e| e.to_string()))));
        rx.recv_timeout(Duration::from_secs(30)).expect("a round").expect("without an error");
    }

    fn write(&self, path: &str, bytes: &[u8]) {
        write(&mut self.engine.lock().unwrap(), path, bytes);
        self.waker.changed();
    }

    /// Wait for `path` to hold `bytes`.
    fn gets(&self, path: &str, bytes: &[u8]) {
        let end = Instant::now() + Duration::from_secs(45);
        while self.engine.lock().unwrap().read(path).ok().as_deref() != Some(bytes) {
            assert!(Instant::now() < end, "{path} did not come");
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for Follower {
    fn drop(&mut self) {
        self.waker.stop();
        if let Some(thread) = self.thread.take() {
            let ended = thread.join();
            if !std::thread::panicking() {
                ended.expect("the thread of follow");
            }
        }
    }
}

fn write(engine: &mut Engine, path: &str, bytes: &[u8]) {
    if engine.uuid_for_path(path).is_err() {
        engine.create_unit(path).expect("create_unit");
    }
    engine.write(path, 0, bytes).expect("write");
}

fn data(seed: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| seed ^ (i as u8).wrapping_mul(31) ^ (i >> 9) as u8).collect()
}

/// One round of a replica that does not follow.
fn round(engine: &mut Engine, ring: &mut RingClient, relay: &Relay) -> SyncRoundResult {
    let account = relay.account();
    let login = account.login().expect("login");
    rounds::sync_once(engine, ring, &account.target(&login), &RoundOptions::default()).expect("a round")
}

/// `/big` is over A's direct limit: its blocks do not go through the ring.  B
/// takes them from A.
#[test]
fn a_change_over_the_direct_limit_arrives() {
    let relay = Relay::start(RingConfig::default());
    let dir = TempDir::new().unwrap();
    let a = Follower::start(dir.path(), "a", 1, &relay, 1024);
    let b = Follower::start(dir.path(), "b", 2, &relay, 1024);
    let big = data(1, 3_000_000);
    a.write("/big", &big);
    b.gets("/big", &big);
    b.write("/back", &data(2, 200_000));
    a.gets("/back", &data(2, 200_000));
}

/// B runs single rounds and is gone in between.  Its change over the direct limit
/// arrives all the same: the round stays until A has it.
#[test]
fn a_single_round_stays_for_a_replica_that_needs_it() {
    let relay = Relay::start(RingConfig::default());
    let dir = TempDir::new().unwrap();
    let a = Follower::start(dir.path(), "a", 1, &relay, 1024);
    let (mut engine, mut ring) = replica(dir.path(), "b", 2);
    let big = data(4, 1_000_000);
    write(&mut engine, "/big", &big);
    let account = relay.account();
    let login = account.login().expect("login");
    let opts = RoundOptions { wait_secs: 0, direct_limit: 1024 };
    let result = rounds::sync_once(&mut engine, &mut ring, &account.target(&login), &opts).expect("a round");
    assert_eq!((result.pushed, result.direct, result.helped), (1, 1, true), "{result:?}");
    a.gets("/big", &big);
    // Nothing to stay for.
    let began = Instant::now();
    let result = round(&mut engine, &mut ring, &relay);
    println!("the next round: {:?}", began.elapsed());
    assert!(!result.helped && began.elapsed() < Duration::from_secs(5), "{result:?}");
}

/// The same with an A that takes longer between two questions than B looks whether
/// anybody still lacks something.
#[test]
fn a_single_round_stays_for_a_slow_replica() {
    let relay = Relay::start(RingConfig::default());
    let dir = TempDir::new().unwrap();
    let a = Follower::slow(dir.path(), "a", 1, &relay, 1024, Duration::from_millis(700));
    let (mut engine, mut ring) = replica(dir.path(), "b", 2);
    let big = data(5, 1_000_000);
    write(&mut engine, "/big", &big);
    let account = relay.account();
    let login = account.login().expect("login");
    let opts = RoundOptions { wait_secs: 0, direct_limit: 1024 };
    let result = rounds::sync_once(&mut engine, &mut ring, &account.target(&login), &opts).expect("a round");
    assert!(result.helped, "{result:?}");
    // B is gone.
    a.gets("/big", &big);
}

/// The ring holds 16 entries, A posts 40: B's single round takes the rest from A,
/// and the next one needs nothing.
#[test]
fn a_single_round_catches_up_behind_the_ring() {
    let relay = Relay::start(RingConfig { max_bytes: 1 << 20, max_entries: 16, ..RingConfig::default() });
    let dir = TempDir::new().unwrap();
    let a = Follower::start(dir.path(), "a", 1, &relay, 1 << 20);
    for i in 0..40u8 {
        write(&mut a.engine.lock().unwrap(), &format!("/f{i}"), &[i; 100]);
    }
    a.round();
    let (mut engine, mut ring) = replica(dir.path(), "b", 2);
    write(&mut engine, "/own", b"own");
    let result = round(&mut engine, &mut ring, &relay);
    assert_eq!((result.f7_replicas, result.f7_needed_without_partner), (1, false), "{result:?}");
    assert_eq!(result.partner_errors, Vec::<String>::new());
    for i in 0..40u8 {
        assert_eq!(engine.read(&format!("/f{i}")).expect("a file of A"), [i; 100]);
    }
    a.gets("/own", b"own");
    let result = round(&mut engine, &mut ring, &relay);
    assert_eq!((result.f7_replicas, result.pushed, result.f7_needed_without_partner), (0, 0, false), "{result:?}");

    // Without A nobody is there, and nothing is needed.
    drop(a);
    let result = round(&mut engine, &mut ring, &relay);
    assert!(result.is_quiet(), "{result:?}");
}

/// The relay forgets its rings.  What both wrote while it was away arrives, and
/// so does what comes later.
#[test]
fn two_replicas_agree_after_a_restart_of_the_relay() {
    let mut relay = Relay::start(RingConfig::default());
    let dir = TempDir::new().unwrap();
    let a = Follower::start(dir.path(), "a", 1, &relay, 1 << 20);
    let b = Follower::start(dir.path(), "b", 2, &relay, 1 << 20);
    a.write("/before", b"before");
    b.gets("/before", b"before");
    relay.down();
    a.write("/a", b"of A");
    b.write("/b", b"of B");
    relay.up();
    a.gets("/b", b"of B");
    b.gets("/a", b"of A");
    a.write("/later", b"later");
    b.gets("/later", b"later");
    b.write("/before", b"after!");
    a.gets("/before", b"after!");
}
