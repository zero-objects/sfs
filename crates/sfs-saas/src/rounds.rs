//! Sync rounds of a container through the relay, for the programs that run
//! them: `sfs-sync`, which has the container for itself, and `sfsd`, which
//! serves it to others at the same time.
//!
//! A round ([`sync_once`]) goes through the relay's ring of the container's
//! channel (SaaS peering, `sfs_sync::RingClient`):
//!
//! 1. the state of the relay's reading client is read and noted in the ring
//!    state (`RingClient::note_reader`): switched on since the last round
//!    (or a new ring state with it on), it needs F7 once, which fills it;
//! 2. `pull` (long poll for `wait_secs`);
//! 3. while the ring state needs F7 (`RingClient::f7_needed`: a gap, a block
//!    the ring did not carry, a kind-2 entry without the reading client, an
//!    entry that does not decode, ...; kept over rounds and restarts until
//!    an F7 succeeds): `catch_up` against the relay's reading client, when
//!    the account has switched it on.  Otherwise F7 runs against the other
//!    replicas that are there ([`crate::mediation`],
//!    `RingClient::catch_up_from`), also without a need of its own when one of
//!    them may hold something this one lacks (`RingClient::use_of`).  With none
//!    that helps the need is reported
//!    ([`SyncRoundResult::f7_needed_without_partner`]) and the round goes on;
//! 4. `publish`.
//!
//! When the pull applies a re-key the container's channel changes: the round
//! joins the channel of `Engine::channel_keys()` and pulls again there.  The
//! CLI holds no identity (no writer key, no X25519 key for a grant): it
//! applies no re-key itself.  An F7 that meets one reports
//! [`SyncRoundResult::rekey_pending`].
//!
//! [`follow`] runs rounds until it is stopped.  Between two of them it waits
//! for the ring on a thread of its own, without the engine; a new entry, a
//! change of the container ([`Waker::changed`]) or a request
//! ([`Waker::round`]) starts the next one.  The connection is kept over all
//! rounds (a new join only after a 401, which the connection does itself, and
//! after a channel change).  While the reading client is off, the replica is
//! there for the others: it answers their questions between its rounds.  A
//! single round only asks.
//!
//! The engine is reached through [`EngineAccess`]: one shared between threads
//! is held for one step at a time, not while the relay or another replica is
//! asked.  An F7 against the reading client is one step.

use std::ffi::OsString;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::Arc;
use std::time::{Duration, Instant};

use sfs_core::version::store::{BindingEvent, NameConflict};
use sfs_core::Engine;
use sfs_sync::{
    replica, EngineAccess, PublishSkipReason, PublishSkipped, RingClient, RingRead, RingTransport, SkipReason, Skipped,
    Standing, SyncError, SyncOutcome, SyncReport, Transport,
};

use crate::config::RingConfig;
use crate::mediation::ClientId;
use crate::net::{NetError, NetTransport};
use crate::peers::{Peers, Question};
use crate::relay_client::RelayConnection;
use crate::srp;

/// Most channel changes (re-keys) one round follows before it gives up.
const MAX_CHANNEL_CHANGES: u32 = 8;
/// Pause of [`follow`] after a failed round.
const RETRY: Duration = Duration::from_secs(10);
/// Pause before the same replicas are asked again when they did not have
/// everything this one needs.
const ASK_AGAIN: Duration = Duration::from_secs(60);
/// The same after one of them was catching up itself, for the replica with the
/// lower id and the other one: the two do not meet that way again.
const BUSY_AGAIN: [Duration; 2] = [Duration::from_secs(1), Duration::from_secs(4)];
/// So many replicas may fail one after the other before the round goes on: what
/// the relay names need not answer.
const MAX_FAILED: usize = 4;
/// Longest stay of a single round for replicas that lack something: longer than
/// one off the ring waits between two rounds ([`RETRY`]).
const STAY: Duration = Duration::from_secs(15);
/// The same when nobody has said so (yet), and after the last question of one
/// that is gone.
const STAY_UNASKED: Duration = Duration::from_secs(5);
/// Longest wait for a replica to read the ring as far as this one has.
const LEVEL: Duration = Duration::from_secs(2);
/// Shortest time between the end of a round and the next one for a change of
/// the container.  A round reads the record of every unit, so after a long one
/// the pause is [`CHANGE_PAUSE_FACTOR`] times its length: a container that
/// changes all the time is not read all the time.
const CHANGE_PAUSE: Duration = Duration::from_millis(500);
const CHANGE_PAUSE_FACTOR: u32 = 5;

/// An account at a relay, with what a login needs.
pub struct Account {
    /// Base URL of the relay (`https://host:port`).
    pub url: String,
    /// DER certificate the relay's TLS is trusted under.
    pub cert_der: Vec<u8>,
    /// Name of the account.
    pub name: String,
    /// Its password.  It does not leave this process (SRP).
    pub password: String,
}

impl std::fmt::Debug for Account {
    // Without the password.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Account").field("url", &self.url).field("name", &self.name).finish_non_exhaustive()
    }
}

impl Account {
    /// The account `name` at `url`; the password and the relay's certificate
    /// (DER as base64) come from the environment variables `password_env` and
    /// `cert_env`, never from the command line.
    pub fn from_env(url: &str, name: &str, password_env: &str, cert_env: &str) -> Result<Account, String> {
        let password = env_var(password_env, "the password of the account")?;
        Ok(Account { url: url.into(), cert_der: cert_from_env(cert_env)?, name: name.into(), password })
    }

    /// Log in.
    pub fn login(&self) -> Result<NetTransport, NetError> {
        NetTransport::login(&self.url, &self.cert_der, &self.name, &self.password)
    }

    /// The root key of the account's container: the account holds it wrapped
    /// under the password, and it is unwrapped here.
    pub fn root_key(&self, login: &NetTransport) -> Result<[u8; 32], String> {
        let wrapped = login.get_wrapped().map_err(|e| format!("the account's wrapped root key: {e}"))?;
        srp::unwrap_root_key_envelope(&self.password, &wrapped).map_err(|e| format!("the account's wrapped root key: {e}"))
    }

    /// Where [`sync_once`] goes with this login.
    pub fn target<'a>(&'a self, login: &'a NetTransport) -> RelayTarget<'a> {
        RelayTarget { base_url: &self.url, cert_der: &self.cert_der, account_token: login.token() }
    }
}

fn env_var(name: &str, what: &str) -> Result<String, String> {
    match std::env::var(name) {
        Ok(v) if !v.is_empty() => Ok(v),
        _ => Err(format!("${name} must be set to {what}")),
    }
}

/// The relay's certificate (DER) from the environment variable `name`, which
/// holds it as base64.
pub fn cert_from_env(name: &str) -> Result<Vec<u8>, String> {
    let cert = env_var(name, "the relay's certificate (DER as base64)")?;
    base64_decode(&cert).map_err(|e| format!("${name}: {e}"))
}

/// Decode standard base64; whitespace is passed over, padding is optional.
fn base64_decode(s: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4 + 3);
    let (mut buf, mut bits) = (0u32, 0u32);
    for ch in s.chars().filter(|c| !c.is_ascii_whitespace()) {
        let val = match ch {
            'A'..='Z' => ch as u32 - 'A' as u32,
            'a'..='z' => ch as u32 - 'a' as u32 + 26,
            '0'..='9' => ch as u32 - '0' as u32 + 52,
            '+' => 62,
            '/' => 63,
            '=' => break,
            _ => return Err(format!("invalid base64 character: {ch:?}")),
        };
        buf = (buf << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    Ok(out)
}

/// The files a synced replica keeps beside its container: the state of the
/// ring client and the host alias.
#[derive(Debug, Clone)]
pub struct ReplicaFiles {
    ring: PathBuf,
    alias: PathBuf,
}

impl ReplicaFiles {
    /// `<container>.ring-state` and `<container>.sfs-sync-alias`, or the same
    /// names in `state_dir`.  A container on a device needs `state_dir`: what
    /// lies in `/dev` is gone with the next start.
    pub fn new(container: &Path, state_dir: Option<&Path>) -> Result<ReplicaFiles, String> {
        let base = match state_dir {
            Some(dir) => {
                let name = container.file_name().ok_or_else(|| format!("{} names no file", container.display()))?;
                dir.join(name)
            }
            None => {
                let kept = std::fs::metadata(container).map_or(true, |m| m.is_file());
                if !kept {
                    return Err(format!("{} is no file: name a directory with --state-dir", container.display()));
                }
                container.to_path_buf()
            }
        };
        let with = |suffix: &str| {
            let mut name: OsString = base.as_os_str().to_owned();
            name.push(suffix);
            PathBuf::from(name)
        };
        Ok(ReplicaFiles { ring: with(".ring-state"), alias: with(".sfs-sync-alias") })
    }

    /// The state of the ring client; a new one without the file.
    pub fn ring_client(&self) -> Result<RingClient, String> {
        RingClient::open(&self.ring).map_err(|e| e.to_string())
    }

    /// The host alias to run with: the stored one, or `given` in the first
    /// run.  `(alias, true)` when it still has to be stored.
    pub fn alias(&self, given: Option<u16>) -> Result<(u16, bool), String> {
        let path = self.alias.display();
        let stored = match std::fs::read_to_string(&self.alias) {
            Ok(text) => {
                let alias = text.trim().parse::<u16>();
                Some(alias.map_err(|_| format!("{path} does not hold a host alias (a number 0..65535)"))?)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(format!("cannot read {path}: {e}")),
        };
        match (stored, given) {
            (None, None) => Err(format!(
                "no host alias stored for this container ({path}): give --alias N on the first run; replicas of one container need distinct aliases"
            )),
            (None, Some(a)) => Ok((a, true)),
            (Some(s), Some(a)) if s != a => Err(format!(
                "--alias {a} differs from the alias {s} stored in {path}: the alias of a replica does not change"
            )),
            (Some(s), _) => Ok((s, false)),
        }
    }

    /// Store the alias: temporary file, synced, renamed over the target.
    pub fn store_alias(&self, alias: u16) -> Result<(), String> {
        use std::io::Write;
        let mut tmp: OsString = self.alias.as_os_str().to_owned();
        tmp.push(".tmp");
        let write = || -> std::io::Result<()> {
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(format!("{alias}\n").as_bytes())?;
            f.sync_all()?;
            std::fs::rename(&tmp, &self.alias)
        };
        write().map_err(|e| format!("cannot store the alias in {}: {e}", self.alias.display()))
    }
}

/// Where and as whom a round talks to the relay.
#[derive(Clone, Copy)]
pub struct RelayTarget<'a> {
    /// Base URL of the relay (`https://host:port`).
    pub base_url: &'a str,
    /// DER certificate the relay's TLS is trusted under.
    pub cert_der: &'a [u8],
    /// Password-scoped token of the account (`NetTransport::token`).
    pub account_token: &'a str,
}

impl std::fmt::Debug for RelayTarget<'_> {
    // Without the account token.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayTarget").field("base_url", &self.base_url).finish_non_exhaustive()
    }
}

/// Parameters of one round.
#[derive(Debug, Clone, Copy)]
pub struct RoundOptions {
    /// Seconds the pull waits for a new ring entry (0: no wait; the relay
    /// allows 30 at most).
    pub wait_secs: u32,
    /// Largest ring entry with blocks `publish` posts as kind 1; the lower
    /// limit of a 413 comes back in [`SyncRoundResult::direct_limit`].
    pub direct_limit: u64,
}

impl Default for RoundOptions {
    fn default() -> Self {
        RoundOptions { wait_secs: 0, direct_limit: RingConfig::default().direct_limit() }
    }
}

/// Why a round failed.
#[derive(Debug)]
pub enum RoundError {
    /// The relay refused the account token (401).  An expired account
    /// token is cured by a new login.
    Auth,
    /// The account registered the channel id with another secret (409):
    /// this replica does not hold the channel's secret.  A new login does
    /// not help.
    ChannelSecret,
    /// The account belongs to a container with another root key: the two are
    /// not replicas of one container.
    OtherContainer,
    /// Any other failure, with a description.
    Failed(String),
}

impl std::fmt::Display for RoundError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RoundError::Auth => write!(f, "the relay refused the account token"),
            RoundError::ChannelSecret => {
                write!(f, "the account holds this channel with another secret (409): this replica lacks the channel secret")
            }
            RoundError::OtherContainer => {
                write!(f, "the account's root key is not the one of this container: they are not replicas of one container")
            }
            RoundError::Failed(s) => f.write_str(s),
        }
    }
}

impl std::error::Error for RoundError {}

fn net_err(what: &str, e: NetError) -> RoundError {
    match e {
        NetError::AuthFailed => RoundError::Auth,
        NetError::ChannelSecretMismatch => RoundError::ChannelSecret,
        e => RoundError::Failed(format!("{what}: {e}")),
    }
}

/// A ring client error; the connection's new join after a 401 that the
/// relay refused too (the account token expired) is [`RoundError::Auth`].
fn sync_err(what: &str, e: SyncError) -> RoundError {
    let rejoin_refused = format!("channel join after 401: {}", NetError::AuthFailed);
    match &e {
        SyncError::Io(msg) if *msg == rejoin_refused => RoundError::Auth,
        _ => failed(what, e),
    }
}

fn failed(what: &str, e: impl std::fmt::Display) -> RoundError {
    RoundError::Failed(format!("{what}: {e}"))
}

/// The result of a single sync round.
#[derive(Debug, Default)]
pub struct SyncRoundResult {
    /// Entries the ring took from this replica (every kind).
    pub pushed: usize,
    /// Entries of other replicas this replica applied.
    pub pulled: usize,
    /// Units with concurrent versions: the key (as UTF-8 where decodable) and
    /// how many versions there are.
    pub conflicts: Vec<(String, usize)>,
    /// The open name conflicts (`Engine::name_conflicts`): units without a
    /// name or place here until they are resolved.
    pub name_conflicts: Vec<NameConflict>,
    /// What the round's imports did with names (`sfs_sync`'s reports).
    pub name_events: Vec<BindingEvent>,
    /// Everything the round left out: units whose path names another unit
    /// on the receiving side, items sealed under a key epoch the receiving
    /// side holds no key for, rejected blocks and records
    /// (`sfs_sync::Skipped`), from the pull and from F7.
    pub skipped: Vec<Skipped>,
    /// Entries `publish` could not get into the ring (refused by the relay's
    /// reading client, too large); they go out again in the next round.
    pub publish_skipped: Vec<PublishSkipped>,
    /// The replica needs F7, the account's reading client is off, and no other
    /// replica is there that helps.  The round went on.
    pub f7_needed_without_partner: bool,
    /// The round ran F7 against the relay's reading client.
    pub f7_ran: bool,
    /// With how many other replicas the round ran F7.
    pub f7_replicas: usize,
    /// Why an F7 with another replica did not run or ended.  It is tried
    /// again.
    pub partner_errors: Vec<String>,
    /// Entries of [`Self::pushed`] that went without their blocks: over the
    /// direct limit.
    pub direct: usize,
    /// A single round stayed, and another replica took from this one what it
    /// lacked.
    pub helped: bool,
    /// A re-key this replica did not apply: the container's owner re-keyed,
    /// and this round holds no identity to take a grant with.  Met by F7
    /// (`SyncOutcome::RekeyPending` or `Revoked`) or, also with the reading
    /// client off, by the pull that took the Writer-Set's ring entry.  The
    /// replica stays at its key epoch; F7 stays needed and runs again in the
    /// next round.
    pub rekey_pending: bool,
    /// How often the container's channel changed (re-key) during the round.
    pub channel_changes: u32,
    /// Whether the relay's reading client is on for the account.
    pub reader_enabled: bool,
    /// The direct limit in effect after the round; the caller passes it to
    /// the next one.
    pub direct_limit: u64,
}

impl SyncRoundResult {
    /// A round that did nothing worth a line.
    pub fn is_quiet(&self) -> bool {
        self.pushed == 0
            && self.pulled == 0
            && self.conflicts.is_empty()
            && self.name_conflicts.is_empty()
            && self.name_events.is_empty()
            && self.skipped.is_empty()
            && self.publish_skipped.is_empty()
            && !self.f7_ran
            && self.f7_replicas == 0
            && self.partner_errors.is_empty()
            && !self.helped
            && !self.f7_needed_without_partner
            && !self.rekey_pending
            && self.channel_changes == 0
    }

    /// The round as text, a line each; the first one is `sync ok …`.
    /// `container` is the path the name conflicts are looked up under.
    pub fn lines(&self, container: &str) -> Vec<String> {
        let mut out = vec![format!("sync ok  pushed={} pulled={}", self.pushed, self.pulled)];
        if !self.conflicts.is_empty() {
            out[0].push_str(&format!("  conflicts={}", self.conflicts.len()));
        }
        out.extend(self.conflicts.iter().map(|(key, n)| format!("  conflict: {key}  [{n} strains]")));
        let decided = self.name_events.iter().filter(|e| !matches!(e, BindingEvent::Conflict(_)));
        out.extend(decided.map(|ev| format!("  {ev}")));
        out.extend(self.name_conflict_lines(container));
        if self.channel_changes > 0 {
            let n = self.channel_changes;
            out.push(format!("  channel changed {n} time(s): re-keyed, joined the new channel"));
        }
        if self.f7_ran {
            out.push("  F7 ran against the relay's reading client".into());
        }
        if self.f7_replicas > 0 {
            out.push(format!("  F7 ran against {} other replica(s)", self.f7_replicas));
        }
        if self.helped {
            out.push("  another replica took from this one what it lacked".into());
        }
        out.extend(self.partner_errors.iter().map(|e| format!("  another replica: {e}")));
        if self.f7_needed_without_partner {
            out.push("  f7_needed_without_partner: true  (the ring cannot bring this replica up to date; run `sfs-sync run --follow` or `sfsd --relay` on another replica at the same time, or switch the relay's reading client on with `sfs-sync reader on`)".into());
        }
        if self.rekey_pending {
            out.push("  rekey pending: the container was re-keyed; this program holds no identity and applies no re-key, this replica stays at its key epoch".into());
        }
        let peer = if self.f7_replicas > 0 { "the other replica" } else { "the relay's reading client" };
        let left_out = self.skipped.iter().map(|s| s.describe("this replica", peer));
        out.extend(left_out.map(|s| format!("  left out: {s}")));
        for p in &self.publish_skipped {
            let what = match p.uuid {
                Some(u) => format!("unit {}", hex::encode(u)),
                None => "the Writer-Set".to_string(),
            };
            out.push(match p.reason {
                PublishSkipReason::Refused { status } => format!(
                    "  not published: {what}  (the relay refused the entry: {status}; it goes out again next round)"
                ),
                PublishSkipReason::TooLarge { limit } => {
                    format!("  not published: {what}  (over the relay's limit of {limit} bytes)")
                }
            });
        }
        out
    }

    /// One line per open name conflict, and where to resolve them.
    pub fn name_conflict_lines(&self, container: &str) -> Vec<String> {
        if self.name_conflicts.is_empty() {
            return Vec::new();
        }
        let head = format!("name conflicts ({}), see sfs-conflicts {container}:", self.name_conflicts.len());
        std::iter::once(head).chain(self.name_conflicts.iter().map(|c| format!("  {c}"))).collect()
    }
}

/// `pull` with `wait` seconds on `conn`; what it applied and left out goes
/// into `result`.  Returns whether a re-key changed the channel.  The state of the reading client is noted in the ring
/// state first (`RingClient::note_reader`).
///
/// The store authenticates with the connection's current channel token
/// (`RelayConnection::store`), also after the pull joined again on a 401.
fn pull_step<E: EngineAccess>(
    engine: &mut E,
    ring_state: &mut RingClient,
    conn: &mut RelayConnection,
    wait: u32,
    result: &mut SyncRoundResult,
) -> Result<bool, RoundError> {
    let copy = conn.reader().map_err(|e| net_err("reader state", e))?;
    let reader = copy.is_some();
    result.reader_enabled = reader;
    ring_state.note_reader(copy).map_err(|e| failed("ring state", e))?;
    let store = reader.then(|| conn.store()).transpose().map_err(|e| net_err("store", e))?;
    let pull = ring_state
        .pull(engine, conn, store.as_ref().map(|s| s as &dyn Transport), wait, None)
        .map_err(|e| sync_err("pull", e))?;
    result.pulled += to_usize(pull.applied);
    result.skipped.extend(pull.skipped);
    result.name_events.extend(pull.name_events);
    result.rekey_pending |= pull.rekey_pending;
    Ok(pull.channel_changed)
}

/// The report of an F7, into `result`.  `false`: it ended at a re-key.
fn note_f7(report: SyncReport, result: &mut SyncRoundResult) -> bool {
    result.skipped.extend(report.skipped);
    result.name_events.extend(report.name_events);
    // This round holds no identity; the re-key stays pending.
    let rekey = matches!(report.outcome, SyncOutcome::RekeyPending | SyncOutcome::Revoked);
    result.rekey_pending |= rekey;
    !rekey
}

/// F7 against the relay's reading client when it is on and the ring state needs
/// it (`RingClient::f7_needed`; a pull that needs it leaves it there); then
/// `publish`.
fn f7_and_publish<E: EngineAccess>(
    engine: &mut E,
    ring_state: &mut RingClient,
    conn: &mut RelayConnection,
    result: &mut SyncRoundResult,
) -> Result<(), RoundError> {
    let reader = result.reader_enabled;
    if reader && ring_state.f7_needed() {
        let mut partner = conn.store().map_err(|e| net_err("store", e))?;
        let report = ring_state
            .catch_up(&mut engine.engine(), &mut partner, conn, None)
            .map_err(|e| sync_err("F7 against the relay's reading client", e))?;
        note_f7(report, result);
        result.f7_ran = true;
    }
    let mut store = reader.then(|| conn.store()).transpose().map_err(|e| net_err("store", e))?;
    let report = ring_state
        .publish(engine, conn, store.as_mut().map(|s| s as &mut dyn Transport), result.direct_limit)
        .map_err(|e| sync_err("publish", e))?;
    result.pushed += to_usize(report.posted);
    result.direct += to_usize(report.direct);
    result.publish_skipped.extend(report.skipped);
    result.direct_limit = report.direct_limit;
    Ok(())
}

/// The other replicas of the channel that are there, with where they stand.
type There = Vec<(ClientId, Standing)>;

/// Who else is there.  With the reading client on nobody asks: it has
/// everything.
fn others(conn: &mut RelayConnection, ring_state: &RingClient, result: &SyncRoundResult) -> Result<There, RoundError> {
    if result.reader_enabled {
        return Ok(There::new());
    }
    let mut there = conn.replicas().map_err(|e| sync_err("replicas", e))?;
    there.retain(|(id, _)| *id != ring_state.client_id());
    Ok(there)
}

/// Whether one of `there` helps this replica.  `serving`: they can ask it as well.
fn any_helps(ring_state: &RingClient, there: &There, serving: bool) -> bool {
    there.iter().any(|(_, standing)| ring_state.use_of(standing, serving).is_some())
}

/// F7 with the replica `id`; `None` when it does not help after all.  The
/// error says whether that replica was catching up itself.
fn f7_with<E: EngineAccess>(
    engine: &mut E,
    ring_state: &mut RingClient,
    peers: &Peers,
    id: ClientId,
    serving: bool,
) -> Result<Option<SyncReport>, (bool, String)> {
    let mut partner = peers.connect(id).map_err(|e| (false, e))?;
    let level = Instant::now() + LEVEL;
    let mut run = || loop {
        let standing = replica::standing_of(&mut partner)?;
        if ring_state.use_of(&standing, serving).is_none() {
            return Ok(None);
        }
        // What this replica lacks came with an entry the other one has not read:
        // its place now would only bring the need back.
        let own = ring_state.standing();
        let behind = own.f7_needed && !ring_state.off_the_ring() && standing.cursor < own.cursor;
        if !behind || Instant::now() >= level {
            return ring_state.catch_up_from(engine, &mut partner, None).map(Some);
        }
        std::thread::sleep(LEVEL / 20);
    };
    let out: Result<_, SyncError> = run();
    out.map_err(|e| (partner.busy, e.to_string()))
}

/// F7 with those of `there` that help, the best first, until none does any more.
/// Returns the pause before they are asked again, `None` when that is not needed.
///
/// When all of them were asked and none has a place at the ring, this replica
/// takes one (`RingClient::found`).
fn f7_with_replicas<E: EngineAccess>(
    engine: &mut E,
    ring_state: &mut RingClient,
    peers: &Peers,
    there: &There,
    serving: bool,
    result: &mut SyncRoundResult,
) -> Result<Option<Duration>, RoundError> {
    let mut order: Vec<&(ClientId, Standing)> = there.iter().collect();
    order.sort_by_key(|(id, standing)| (ring_state.use_of(standing, serving), *id));
    let (mut taken, mut failures, mut pause) = (0, 0, None);
    // Who asks this replica now would wait for it, and it perhaps for them.
    peers.set_busy(true);
    for (id, standing) in order {
        // An earlier one may have brought everything.
        if ring_state.use_of(standing, serving).is_none() {
            continue;
        }
        match f7_with(engine, ring_state, peers, *id, serving) {
            Ok(None) => {}
            Ok(Some(report)) => {
                result.f7_replicas += 1;
                taken += usize::from(note_f7(report, result));
            }
            Err((true, _)) => pause = Some(BUSY_AGAIN[usize::from(ring_state.client_id() > *id)]),
            Err((false, e)) => {
                pause = pause.or(Some(RETRY));
                result.partner_errors.push(format!("{}: {e}", hex::encode(id)));
                failures += 1;
                if failures == MAX_FAILED {
                    break;
                }
            }
        }
    }
    peers.set_busy(false);
    if taken > 0 && taken == there.len() {
        ring_state.found(engine).map_err(|e| failed("ring state", e))?;
    }
    if ring_state.f7_needed() {
        return Ok(pause.or(Some(ASK_AGAIN)));
    }
    // What the pull left out has come now.
    result.skipped.retain(|s| !matches!(s.reason, SkipReason::BlocksDirectUnavailable | SkipReason::BlockUnavailable { .. }));
    Ok(pause)
}

/// Whether this replica needs F7 and got none in this round.
fn without_partner(ring_state: &RingClient, result: &SyncRoundResult) -> bool {
    ring_state.f7_needed() && !result.reader_enabled && result.f7_replicas == 0
}

/// The F7 with other replicas in a single round.
fn ask_once<E: EngineAccess>(
    engine: &mut E,
    ring_state: &mut RingClient,
    conn: &mut RelayConnection,
    relay: &RelayTarget<'_>,
    result: &mut SyncRoundResult,
) -> Result<(), RoundError> {
    let there = others(conn, ring_state, result)?;
    if any_helps(ring_state, &there, false) {
        match conn.peers(relay.cert_der, ring_state.client_id(), &ring_state.standing(), None) {
            Ok(peers) => {
                let patience = Instant::now() + 3 * RETRY;
                while let Some(pause) = f7_with_replicas(engine, ring_state, &peers, &there, false, result)? {
                    // Only a busy one is worth waiting for.
                    if pause >= RETRY || Instant::now() + pause > patience {
                        break;
                    }
                    std::thread::sleep(pause);
                }
            }
            Err(e) => result.partner_errors.push(e),
        }
    }
    result.f7_needed_without_partner = without_partner(ring_state, result);
    Ok(())
}

/// Answer the replicas that lack something, at the end of a single round.  What
/// goes wrong here does not undo the round.
fn stay<E: EngineAccess>(
    engine: &mut E,
    ring_state: &RingClient,
    conn: &RelayConnection,
    relay: &RelayTarget<'_>,
    result: &mut SyncRoundResult,
) {
    // One that needs F7 itself has nothing to give that ends a need.
    if ring_state.f7_needed() {
        return;
    }
    let mut asking = conn.clone();
    let mut lacking = |result: &SyncRoundResult| -> Option<(bool, bool)> {
        let there = others(&mut asking, ring_state, result).ok()?;
        Some((there.iter().any(|(_, standing)| standing.f7_needed), !there.is_empty()))
    };
    let Some((mut lacks, somebody)) = lacking(result) else { return };
    // Who takes a change without its blocks says so a moment later.
    let soon = somebody && result.direct > 0;
    if !(lacks || soon) {
        return;
    }
    let (tx, questions) = mpsc::channel();
    let ask: crate::peers::Questions = Box::new(move |question| tx.send(question).is_ok());
    let standing = ring_state.standing();
    let peers = match conn.peers(relay.cert_der, ring_state.client_id(), &standing, Some(ask)) {
        Ok(peers) => peers,
        Err(e) => return result.partner_errors.push(e),
    };
    let mut quiet = Instant::now();
    loop {
        match questions.recv_timeout(STAY_UNASKED / 20) {
            Ok(question) => {
                let answer = replica::answer(&mut engine.engine(), ring_state, &question.bytes);
                result.helped |= question.answer.send(answer).is_ok();
                quiet = Instant::now();
                continue;
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return,
        }
        match lacking(result) {
            Some((still, _)) => lacks = still,
            None => return,
        }
        // One that is connected takes its time between two questions, and the
        // relay may not know of its need.
        let asked = peers.asked();
        let patience = if asked || (lacks && !result.helped) { STAY } else { STAY_UNASKED };
        let done = !lacks && !asked && (result.helped || !soon);
        if done || quiet.elapsed() >= patience || peers.trouble().is_some() {
            return;
        }
    }
}

/// Join the channel of the container's current root key.
fn join<E: EngineAccess>(engine: &mut E, relay: &RelayTarget<'_>) -> Result<RelayConnection, RoundError> {
    let keys = engine.engine().channel_keys().map_err(|e| failed("channel keys", e))?;
    RelayConnection::join(relay.base_url, relay.cert_der, relay.account_token, Arc::new(keys))
        .map_err(|e| net_err("join", e))
}

fn changed_too_often(changes: u32) -> Result<(), RoundError> {
    if changes > MAX_CHANNEL_CHANGES {
        return Err(RoundError::Failed(format!("the channel changed {MAX_CHANNEL_CHANGES} times in one round")));
    }
    Ok(())
}

/// Run one sync round through the relay: pull, F7 when needed and possible,
/// publish.
///
/// `engine` must be open; `ring_state` is the replica's state file
/// (`RingClient::open`), saved by the ring client after each step.  The
/// round joins the container's channel itself and joins again after a
/// re-key.  F7 runs when this round's pull needs it, when the ring state
/// kept the need from an earlier round (K1), once after the reading
/// client was switched on (also for a new ring state with it on: before the
/// first `publish`), and while it is off against a replica that may hold
/// something this one lacks.
///
/// With the reading client off the call takes some seconds longer when a replica
/// that is there lacks something, for example the blocks of a change that went
/// out without them: it can take that from this one, which is gone afterwards.
pub fn sync_once<E: EngineAccess>(
    engine: &mut E,
    ring_state: &mut RingClient,
    relay: &RelayTarget<'_>,
    opts: &RoundOptions,
) -> Result<SyncRoundResult, RoundError> {
    let mut result = SyncRoundResult { direct_limit: opts.direct_limit, ..SyncRoundResult::default() };
    let mut wait = opts.wait_secs;
    loop {
        let mut conn = join(engine, relay)?;
        if pull_step(engine, ring_state, &mut conn, wait, &mut result)? {
            // The pull stopped after the re-key; the new channel's ring
            // answers the old ring id with a gap, and F7 follows.
            result.channel_changes += 1;
            changed_too_often(result.channel_changes)?;
            wait = 0;
            continue;
        }
        ask_once(engine, ring_state, &mut conn, relay, &mut result)?;
        f7_and_publish(engine, ring_state, &mut conn, &mut result)?;
        stay(engine, ring_state, &conn, relay, &mut result);
        break;
    }
    note_conflicts(&engine.engine(), &mut result)?;
    Ok(result)
}

/// What ends the wait between two rounds of [`follow`].
enum Wake {
    Changed,
    Round(Answer),
    Stop,
    /// From the [`Ear`] with this number.
    Ring(u64, Heard),
    /// Of another replica.
    Peer(Question),
}

type Answer = Box<dyn FnOnce(Result<&SyncRoundResult, &RoundError>) + Send>;

/// An answer of the ring, and what it was asked with.
struct Heard {
    ring_id: Option<[u8; 16]>,
    from: u64,
    read: Result<RingRead, SyncError>,
}

/// Starts the next round of a [`follow`], or stops it, from any thread.
#[derive(Clone)]
pub struct Waker(Sender<Wake>);

// Without a receiver no `follow` runs: there is nobody to tell.
impl Waker {
    /// The container changed.  The change goes out in the next round, which
    /// comes shortly after the last one at the earliest.
    pub fn changed(&self) {
        let _ = self.0.send(Wake::Changed);
    }

    /// Run a round now and pass its result to `answer`.  Without a running
    /// [`follow`] `answer` is dropped.
    pub fn round(&self, answer: impl FnOnce(Result<&SyncRoundResult, &RoundError>) + Send + 'static) {
        let _ = self.0.send(Wake::Round(Box::new(answer)));
    }

    /// End after the running round; a wait ends at once.
    pub fn stop(&self) {
        let _ = self.0.send(Wake::Stop);
    }
}

/// The other end of the [`Waker`]s, for one [`follow`].
pub struct Wakes {
    waker: Waker,
    wakes: Receiver<Wake>,
}

impl Default for Wakes {
    fn default() -> Self {
        let (tx, wakes) = mpsc::channel();
        Wakes { waker: Waker(tx), wakes }
    }
}

impl Wakes {
    /// A new pair of ends.
    pub fn new() -> Self {
        Self::default()
    }

    /// The end to wake with.
    pub fn waker(&self) -> Waker {
        self.waker.clone()
    }

    /// The next wake, until `due` (`None`: without end); `None` when it came.
    fn next(&self, due: Option<Instant>) -> Option<Wake> {
        match due {
            Some(due) => match self.wakes.recv_timeout(due.saturating_duration_since(Instant::now())) {
                Ok(wake) => Some(wake),
                Err(RecvTimeoutError::Timeout) => None,
                Err(RecvTimeoutError::Disconnected) => unreachable!("the wakes hold a waker themselves"),
            },
            None => Some(self.wakes.recv().expect("the wakes hold a waker themselves")),
        }
    }
}

/// What the ring is asked with: ring id, first entry, and
/// `RelayConnection::calls`.
type Place = (Option<[u8; 16]>, u64, Option<u64>);

/// Waits for the ring on a thread of its own.  The thread ends with its next
/// answer once this value is gone.
struct Ear {
    number: u64,
    ask: Sender<Place>,
    /// A question is out.
    listening: bool,
}

impl Ear {
    fn new(number: u64, mut conn: RelayConnection, wait_secs: u32, waker: Waker) -> std::io::Result<Ear> {
        let (ask, questions) = mpsc::channel::<Place>();
        std::thread::Builder::new().name("sfs-ring".into()).spawn(move || {
            for (ring_id, from, calls) in questions {
                conn.calls = calls;
                let read = conn.read_from(ring_id, from, wait_secs);
                if waker.0.send(Wake::Ring(number, Heard { ring_id, from, read })).is_err() {
                    return;
                }
            }
        })?;
        Ok(Ear { number, ask, listening: false })
    }

    /// Ask for what comes after the entries `state` has, or for a replica that
    /// comes after those `calls`.
    fn listen(&mut self, state: &RingClient, calls: Option<u64>) {
        if !self.listening {
            // The cursor is a number the ring gave; the thread is there while
            // `ask` is.
            self.listening = self.ask.send((state.ring_id(), state.cursor().saturating_add(1), calls)).is_ok();
        }
    }
}

/// Why the rounds over one connection ended.
enum End {
    Stopped,
    /// They go on over a new one.
    ChannelChanged,
}

/// Rounds until [`Waker::stop`], or until `on_round` breaks.
///
/// `login` is the first login of a caller that opened the container with the
/// key of the account.  With `None` the rounds log in themselves, and compare
/// the key the account holds, if it holds one, with the container's: under
/// another key the two would use different channels and never meet.
///
/// After a failed round `on_round` gets the error, and after a pause the
/// rounds go on with a new login.  Only [`RoundError::ChannelSecret`] and
/// [`RoundError::OtherContainer`] end them: a login does not cure these.
///
/// `opts.wait_secs` is how long the relay holds a question for new entries;
/// without any a round runs that often.  It costs little while the container
/// has not changed since the last one that went well: what is published and the
/// conflicts are then not looked up again, unless [`Waker::round`] asked.
pub fn follow<E: EngineAccess>(
    engine: &mut E,
    ring_state: &mut RingClient,
    account: &Account,
    login: Option<NetTransport>,
    wakes: &Wakes,
    opts: &RoundOptions,
    on_round: &mut dyn FnMut(Result<&SyncRoundResult, &RoundError>) -> ControlFlow<()>,
) -> Result<(), RoundError> {
    let mut key_known = login.is_some();
    let mut login = login;
    let mut rounds = Rounds {
        engine,
        ring_state,
        wakes,
        on_round,
        wait_secs: opts.wait_secs,
        direct_limit: opts.direct_limit,
        answers: Vec::new(),
        ears: 0,
        changes: 0,
        again: None,
    };
    loop {
        let end = match &login {
            Some(login) => rounds.on_channel(&account.target(login)),
            None => log_in(account, rounds.engine, &mut key_known).map(|new| {
                login = Some(new);
                End::ChannelChanged
            }),
        };
        let error = match end {
            Ok(End::Stopped) => return Ok(()),
            Ok(End::ChannelChanged) => continue,
            Err(e) => e,
        };
        for answer in rounds.answers.drain(..) {
            answer(Err(&error));
        }
        if (rounds.on_round)(Err(&error)).is_break() {
            return Ok(());
        }
        if matches!(error, RoundError::ChannelSecret | RoundError::OtherContainer) {
            return Err(error);
        }
        let due = Instant::now() + RETRY;
        while let Some(wake) = wakes.next(Some(due)) {
            match wake {
                Wake::Stop => return Ok(()),
                Wake::Round(answer) => {
                    rounds.answers.push(answer);
                    break;
                }
                // The next round comes anyway; an ear of the lost connection, and
                // a question over it.
                Wake::Changed | Wake::Ring(..) | Wake::Peer(_) => {}
            }
        }
        login = None;
    }
}

fn log_in<E: EngineAccess>(account: &Account, engine: &mut E, key_known: &mut bool) -> Result<NetTransport, RoundError> {
    let login = account.login().map_err(|e| failed("login", e))?;
    if !*key_known {
        // Without a wrapped key the account cannot tell.
        if let Ok(key) = account.root_key(&login) {
            if key != engine.engine().root_key().map_err(|e| failed("root key", e))? {
                return Err(RoundError::OtherContainer);
            }
        }
        *key_known = true;
    }
    Ok(login)
}

/// The state of a [`follow`].
struct Rounds<'a, E> {
    engine: &'a mut E,
    ring_state: &'a mut RingClient,
    wakes: &'a Wakes,
    on_round: &'a mut dyn FnMut(Result<&SyncRoundResult, &RoundError>) -> ControlFlow<()>,
    wait_secs: u32,
    direct_limit: u64,
    /// Who waits for the next result.
    answers: Vec<Answer>,
    /// How many ears there were.
    ears: u64,
    /// Channel changes in a row.
    changes: u32,
    /// These replicas did not bring everything: they are asked again then, or
    /// when others are there or one of them stands elsewhere.
    again: Option<(Instant, There)>,
}

/// The connections to other replicas, or why there are none.
type Near = Option<Result<Peers, String>>;

impl<E: EngineAccess> Rounds<'_, E> {
    /// Rounds over one connection, until the channel changes.
    fn on_channel(&mut self, relay: &RelayTarget<'_>) -> Result<End, RoundError> {
        let mut conn = join(self.engine, relay)?;
        self.ears += 1;
        let mut ear = Ear::new(self.ears, conn.clone(), self.wait_secs, self.wakes.waker())
            .map_err(|e| failed("a thread that waits for the ring", e))?;
        let mut near: Near = None;
        // The header commit up to which everything is published.
        let mut settled: Option<u64> = None;
        loop {
            let began = Instant::now();
            let mut result = SyncRoundResult { direct_limit: self.direct_limit, ..SyncRoundResult::default() };
            let channel_changed = pull_step(self.engine, self.ring_state, &mut conn, 0, &mut result)?;
            // What is committed after this goes out with the next round.
            let seq = self.engine.engine().header().commit_seq;
            if !channel_changed {
                self.show(&mut near, &conn, relay, &result);
                self.ask(near.as_ref(), others(&mut conn, self.ring_state, &result)?, &mut result)?;
            }
            let at_rest = settled == Some(seq) && !self.ring_state.f7_needed() && result.f7_replicas == 0;
            if channel_changed {
                result.channel_changes = 1;
                self.changes += 1;
            } else {
                self.changes = 0;
                if !at_rest || !self.answers.is_empty() {
                    f7_and_publish(self.engine, self.ring_state, &mut conn, &mut result)?;
                    note_conflicts(&self.engine.engine(), &mut result)?;
                    let f7 = result.f7_ran || result.f7_replicas > 0 || self.ring_state.f7_needed();
                    settled = (result.publish_skipped.is_empty() && !f7).then_some(seq);
                }
                // After a channel change only the next round publishes: who
                // asked for one waits for it.
                for answer in self.answers.drain(..) {
                    answer(Ok(&result));
                }
            }
            self.direct_limit = result.direct_limit;
            if (self.on_round)(Ok(&result)).is_break() {
                return Ok(End::Stopped);
            }
            if channel_changed {
                changed_too_often(self.changes)?;
                return Ok(End::ChannelChanged);
            }
            if let Some(Ok(peers)) = &near {
                peers.tell(&self.ring_state.standing());
            }
            if self.wait(&mut ear, began, conn.calls.take())?.is_break() {
                return Ok(End::Stopped);
            }
        }
    }

    /// Be there for the other replicas while the reading client is off.
    fn show(&self, near: &mut Near, conn: &RelayConnection, relay: &RelayTarget<'_>, result: &SyncRoundResult) {
        if result.reader_enabled {
            *near = None;
        } else if near.is_none() {
            let waker = self.wakes.waker();
            let questions = Box::new(move |question| waker.0.send(Wake::Peer(question)).is_ok());
            let standing = self.ring_state.standing();
            *near = Some(conn.peers(relay.cert_der, self.ring_state.client_id(), &standing, Some(questions)));
        }
    }

    /// F7 with those of `there` that help.
    fn ask(
        &mut self,
        near: Option<&Result<Peers, String>>,
        there: There,
        result: &mut SyncRoundResult,
    ) -> Result<(), RoundError> {
        let helps = any_helps(self.ring_state, &there, true);
        let later = self.again.as_ref().is_some_and(|(at, same)| Instant::now() < *at && *same == there);
        if helps && later {
            return Ok(());
        }
        self.again = None;
        match near {
            Some(Ok(peers)) if helps => {
                // A single round of another replica stays for who lacks something.
                peers.tell(&self.ring_state.standing());
                let pause = f7_with_replicas(self.engine, self.ring_state, peers, &there, true, result)?;
                self.again = pause.map(|pause| (Instant::now() + pause, there));
                // A busy one is asked again at once.
                if pause.is_some_and(|pause| pause < RETRY) {
                    return Ok(());
                }
            }
            Some(Ok(peers)) if self.ring_state.f7_needed() => result.partner_errors.extend(peers.trouble()),
            Some(Err(e)) if helps || self.ring_state.f7_needed() => result.partner_errors.push(e.clone()),
            _ => {}
        }
        result.f7_needed_without_partner = without_partner(self.ring_state, result);
        Ok(())
    }

    /// Wait for the next round after one that `began` then; `Break`: stop.
    fn wait(&mut self, ear: &mut Ear, began: Instant, calls: Option<u64>) -> Result<ControlFlow<()>, RoundError> {
        let now = Instant::now();
        let calm = now + CHANGE_PAUSE.max((now - began) * CHANGE_PAUSE_FACTOR);
        let mut due = self.again.as_ref().map(|(at, _)| *at);
        // N3: only a replica off the ring stands still; a need kept from an
        // earlier round does not stop the ring's entries.
        if self.ring_state.off_the_ring() {
            // The ring answers a gap at once: asking it would be a loop
            // without a pause.
            let pause = now + RETRY.min(Duration::from_secs(u64::from(self.wait_secs)));
            due = Some(due.map_or(pause, |d| d.min(pause)));
        } else {
            ear.listen(self.ring_state, calls);
        }
        loop {
            match self.wakes.next(due) {
                None => return Ok(ControlFlow::Continue(())),
                Some(Wake::Stop) => return Ok(ControlFlow::Break(())),
                Some(Wake::Round(answer)) => {
                    self.answers.push(answer);
                    return Ok(ControlFlow::Continue(()));
                }
                Some(Wake::Changed) => due = Some(due.map_or(calm, |d| d.min(calm))),
                Some(Wake::Ring(number, heard)) if number == ear.number => {
                    ear.listening = false;
                    let read = heard.read.map_err(|e| sync_err("pull", e))?;
                    self.ring_state.put_ahead(heard.ring_id, heard.from, read);
                    return Ok(ControlFlow::Continue(()));
                }
                // An ear of an earlier connection.
                Some(Wake::Ring(..)) => {}
                Some(Wake::Peer(question)) => {
                    let answer = replica::answer(&mut self.engine.engine(), self.ring_state, &question.bytes);
                    // The other replica may be gone.
                    let _ = question.answer.send(answer);
                }
            }
        }
    }
}

fn to_usize(n: u64) -> usize {
    usize::try_from(n).unwrap_or(usize::MAX)
}

/// The open conflicts of `engine`, into `result`.
fn note_conflicts(engine: &Engine, result: &mut SyncRoundResult) -> Result<(), RoundError> {
    result.conflicts = conflicts(engine)?;
    result.name_conflicts = engine.name_conflicts().map_err(|e| failed("name conflicts", e))?;
    Ok(())
}

/// The units with concurrent versions, and how many each has.
fn conflicts(engine: &Engine) -> Result<Vec<(String, usize)>, RoundError> {
    let mut out = Vec::new();
    for unit in engine.sync_manifest().map_err(|e| failed("manifest", e))? {
        if engine.has_conflict(&unit.key).map_err(|e| failed("conflict check", e))? {
            let strains = engine.unit_strains_of(unit.uuid).map_err(|e| failed("conflict check", e))?;
            out.push((String::from_utf8_lossy(&unit.key).into_owned(), strains.map_or(1, |s| s.len())));
        }
    }
    Ok(out)
}

/// The open conflicts of a container, without a sync.
pub fn local_status(engine: &Engine) -> Result<SyncRoundResult, RoundError> {
    let mut result = SyncRoundResult::default();
    note_conflicts(engine, &mut result)?;
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_of_every_length() {
        for (text, bytes) in [("", &b""[..]), ("Zg==", b"f"), ("Zm8=", b"fo"), ("Zm8", b"fo"), ("Zm9v\nYg ==", b"foob")] {
            assert_eq!(base64_decode(text).as_deref(), Ok(bytes), "{text:?}");
        }
        assert!(base64_decode("Zg-_").is_err(), "the URL alphabet");
    }

    /// The two files lie beside the container or in the state directory, and
    /// the alias of a replica does not change.
    #[test]
    fn replica_files() {
        let dir = tempfile::TempDir::new().unwrap();
        let container = dir.path().join("a.sfs");
        let kept = dir.path().join("state");
        std::fs::create_dir(&kept).unwrap();
        let beside = ReplicaFiles::new(&container, None).unwrap();
        let apart = ReplicaFiles::new(&container, Some(&kept)).unwrap();
        assert_eq!(beside.ring, dir.path().join("a.sfs.ring-state"));
        assert_eq!(apart.alias, kept.join("a.sfs.sfs-sync-alias"));

        assert!(apart.alias(None).unwrap_err().contains("--alias"));
        assert_eq!(apart.alias(Some(3)), Ok((3, true)));
        apart.store_alias(3).unwrap();
        assert_eq!(apart.alias(None), Ok((3, false)));
        assert_eq!(apart.alias(Some(3)), Ok((3, false)));
        assert!(apart.alias(Some(4)).is_err());
        assert_eq!(beside.alias(Some(4)), Ok((4, true)), "another place");
        std::fs::write(&apart.alias, "three").unwrap();
        assert!(apart.alias(Some(3)).is_err());
    }

    /// Beside a device nothing stays.
    #[cfg(unix)]
    #[test]
    fn a_device_needs_a_state_directory() {
        let null = Path::new("/dev/null");
        assert!(ReplicaFiles::new(null, None).unwrap_err().contains("--state-dir"));
        let files = ReplicaFiles::new(null, Some(Path::new("/var/lib/sfs"))).unwrap();
        assert_eq!(files.ring, Path::new("/var/lib/sfs/null.ring-state"));
    }
}
