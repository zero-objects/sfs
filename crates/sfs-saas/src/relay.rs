//! SaaS peering — channels and rings at the relay.
//!
//! Peers of one container derive the same channel from their root key
//! (`sfs_core::crypto::channel`): a public id and an access secret.  An
//! account registers the channel with its secret (TOFU per account) and
//! joins it by a challenge/response over the secret, the pattern of
//! [`crate::p2p`].  The join yields a channel token for the ring routes.
//!
//! ```text
//! POST /v1/ch/<hex64>/register   account token, body secret [32]
//!      200 created, or registered with the same secret; 409 other secret
//! POST /v1/ch/<hex64>/challenge  account token → nonce [32] (60 s, single use)
//!      404 without channel
//! POST /v1/ch/<hex64>/auth       account token, body nonce ‖ response [64]
//!      → channel token (32 random bytes as hex, 1 h, RAM only)
//!      401 unknown, used or expired nonce, or wrong response; 404 without channel
//! POST /v1/ch/<hex64>/ring       channel token, body SFr1 entry → seq u64 LE
//!      400 broken header, broken kind-2 entry or kind 2 with blocks
//!      413 kind 1 over `direct_limit`, any other entry over `max_bytes`
//!          (body: that limit as u64 LE)
//!      reading client on, the entry goes into the ring only after it:
//!      400 broken entry, 409 Writer-Set refused (downgrade guard) or key grant
//!      refused (no Writer-Set stored, not signed by its owner), 507 no room left
//!      for the account (`SFS_READER_BYTES`), 500 ingest failed
//! GET  /v1/ch/<hex64>/ring?from=N&wait=S&calls=C   channel token, header x-sfs-ring-id optional
//!      200 ring_id | head u64 | count u32 | (seq u64 | len u32 | entry)*
//!      410 ring_id | tail u64 | head u64
//!      429 the account already runs `readers_per_account` reads
//! GET  /v1/ch/<hex64>/replicas   channel token → calls u64 | (client id [16] | len u8 | note)*,
//!      the replicas that are there and answer others ([`crate::mediation`]), and
//!      how often one came or stood elsewhere
//! *    /v1/ch/<hex64>/store/<route> channel token → data route /v1/<route> of the
//!      reading client, storage key from account and id
//!      404 the reading client is off for the channel's account
//!      507 a write, and no room left for the account
//! ```
//!
//! # State
//!
//! Channels, rings, nonces and channel tokens live in RAM only.  A server
//! restart empties all of it; every new ring gets a random `ring_id`, so a
//! client still holding the old id reads 410 and catches up over F7.
//!
//! An account sees only its own channels: the registry is keyed by account,
//! then by channel id.  Two accounts with the same id hold two separate
//! channels, and in the reading client two separate stores, one per account
//! and id ([`crate::reader`]).  A channel token is valid for exactly the
//! channel it was issued for: account, id and the channel's generation.  A
//! channel that was removed and registered again is a new generation, and so
//! are all channels of an account whose credentials changed; tokens of the old
//! one answer 401.
//!
//! The access secret is kept in a [`Zeroizing`] slot on the heap, written
//! there directly, and never logged.
//!
//! # Ring
//!
//! Entries are numbered from 1.  `head` is the newest number (0 for an empty
//! ring), `tail` the oldest number still held.  A read from `from`:
//!
//! - `from < tail`, or an `x-sfs-ring-id` other than the ring's: 410;
//! - `from > head`: 200 with no entries and `head`, after waiting up to
//!   `wait` seconds (capped at 30) for a post, or for a replica that comes or
//!   stands elsewhere now ([`crate::mediation`]);
//! - otherwise the entries from `from` on, at most 8 MiB and at most
//!   1024 entries per answer (at least one entry, so a reader always
//!   progresses); the reader continues from the next number.
//!
//! The wait uses one [`Notify`] per channel; a post wakes all waiting
//! readers.  No mutex is held while waiting.
//!
//! # Limits (F-A4; values in [`RingConfig`])
//!
//! The byte limits count every entry as its length plus [`ENTRY_OVERHEAD`]
//! bytes of bookkeeping.  The 413 checks (`direct_limit`, `max_bytes`)
//! compare the bare entry length.
//!
//! - entries per ring: `max_entries`; the ring's oldest entry goes first;
//! - ring bytes per account: the rings of one account hold at most
//!   `max_bytes` together; the oldest entry of the account's largest ring goes
//!   first, so a ring that fills up (a container published anew after a
//!   re-key) pushes out its own entries, not those of the smaller ones;
//! - ring bytes of the relay: at most `total_bytes`; above, the account
//!   holding the most bytes gives way in the same manner; nothing is refused;
//! - channels per account: `channels_per_account`; registering one more
//!   removes the account's least recently used channel (last register, auth,
//!   ring POST or GET, or store route); its tokens answer 401;
//! - channels of the relay: `max_channels`; registering one more removes the
//!   least recently used channel of the account with the most channels;
//! - time: a channel unused for `idle_secs` is removed;
//! - concurrent ring reads per account: `readers_per_account`; one more
//!   answers 429.
//!
//! # Rate
//!
//! The account-token routes consume from the account's bucket; the ring
//! routes and the store routes consume from the bucket of the account the
//! channel belongs to.
//!
//! # Reading client
//!
//! When the server has a reading client ([`crate::reader`]) and the channel's
//! account switched it on, a POST decodes the entry and stores it in the store
//! of the binding's account and id before the entry goes into the ring; a
//! failed ingest leaves the ring unchanged.  The ingest runs before the
//! registry lock is taken.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Bytes;
use axum::http::{HeaderMap, Method, StatusCode};
use sfs_core::crypto::channel::{channel_response, ct_eq_32};
use sfs_sync::ring::{self, EntryKind};
use sfs_sync::SyncError;
use sha2::{Digest, Sha256};
use tokio::sync::{Notify, Semaphore};
use zeroize::Zeroizing;

use crate::config::RingConfig;
use crate::reader::{self, reader_account_key, AccountCopy, ReaderError};
use crate::server::{authed_account, bin_ok, empty_ok, plain_err, sync_err, AppState, LockRecover};
use crate::store::EngineStore;
use crate::store_routes::{self, dispatch_store};
use crate::wire::HEADER_RING_ID;

/// Validity of a challenge nonce.
pub const NONCE_TTL: Duration = Duration::from_secs(60);
/// Validity of a channel token.
pub const CHANNEL_TOKEN_TTL: Duration = Duration::from_secs(60 * 60);
/// Expired channel tokens are swept at most this often.
pub const TOKEN_GC_INTERVAL: Duration = Duration::from_secs(60);
/// Cap of the `wait` query parameter (seconds).
pub const MAX_WAIT_SECS: u32 = 30;
/// Byte budget of one read answer (entries plus their 12-byte framing).
pub const READ_RESPONSE_BUDGET: usize = 8 * 1024 * 1024;
/// Most entries in one read answer (W-N1): bounds the work under the
/// registry lock; the reader continues from the next number.
pub const MAX_ENTRIES_PER_READ: usize = 1024;
/// Bookkeeping bytes the byte limits count per entry on top of its length
/// (G-N2).
pub const ENTRY_OVERHEAD: u64 = 64;

/// Idle channels removed in one go, so that a `register` after a quiet time
/// holds the registry lock briefly.
const MAX_EXPIRED_AT_ONCE: usize = 64;

// `RingConfig::validate` bounds the reader count by tokio's permit limit.
const _: () = assert!(RingConfig::MAX_READERS_PER_ACCOUNT == Semaphore::MAX_PERMITS);

type Resp = (StatusCode, HeaderMap, Vec<u8>);

// ── Ring ─────────────────────────────────────────────────────────────────────

/// Outcome of [`Ring::read`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RingSlice {
    /// Entries from `from` on (possibly none) and the current head.
    Entries {
        /// Number of the newest entry, 0 for an empty ring.
        head: u64,
        /// `(seq, entry)` in ascending order.
        entries: Vec<(u64, Bytes)>,
    },
    /// `from` lies below the tail, or the ring id did not match.
    Gap {
        /// Number of the oldest entry held (`head + 1` for an empty ring).
        tail: u64,
        /// Number of the newest entry, 0 for an empty ring.
        head: u64,
    },
}

/// The entries of one channel, in RAM.
///
/// The ring only numbers and holds entries; the limits are applied by the
/// [`ChannelRegistry`], which sees all rings.
#[derive(Debug)]
struct Ring {
    ring_id: [u8; 16],
    /// The entries `tail..=head`, oldest first.
    entries: VecDeque<Bytes>,
    head: u64,
    /// Counted bytes ([`cost`]) of the entries held.
    bytes: u64,
}

/// What the byte limits count for an entry: its length plus
/// [`ENTRY_OVERHEAD`].
fn cost(entry: &Bytes) -> u64 {
    entry.len() as u64 + ENTRY_OVERHEAD
}

impl Ring {
    /// An empty ring with id `ring_id`.
    fn new(ring_id: [u8; 16]) -> Self {
        Self {
            ring_id,
            entries: VecDeque::new(),
            head: 0,
            bytes: 0,
        }
    }

    /// Number of the oldest entry held; `head + 1` for an empty ring.
    fn tail(&self) -> u64 {
        self.head + 1 - self.entries.len() as u64
    }

    /// Append `entry`; returns its number.
    fn push_back(&mut self, entry: Bytes) -> u64 {
        self.head += 1;
        self.bytes += cost(&entry);
        self.entries.push_back(entry);
        self.head
    }

    /// Take out the oldest entry.
    fn pop_front(&mut self) -> Option<Bytes> {
        let entry = self.entries.pop_front()?;
        self.bytes -= cost(&entry);
        Some(entry)
    }

    /// Read from number `from` on (see the module documentation).
    ///
    /// `budget` caps the answer at entries plus 12 bytes framing each, and
    /// at most [`MAX_ENTRIES_PER_READ`] entries go out.
    fn read(&self, ring_id: Option<[u8; 16]>, from: u64, budget: usize) -> RingSlice {
        let (tail, head) = (self.tail(), self.head);
        if ring_id.is_some_and(|id| id != self.ring_id) || from < tail {
            return RingSlice::Gap { tail, head };
        }
        if from > head {
            return RingSlice::Entries {
                head,
                entries: Vec::new(),
            };
        }
        // tail <= from <= head, so the index lies inside the ring.
        let start = (from - tail) as usize;
        let mut entries =
            Vec::with_capacity((self.entries.len() - start).min(MAX_ENTRIES_PER_READ));
        let mut used = 0usize;
        for (seq, entry) in (from..).zip(self.entries.range(start..)) {
            if entries.len() == MAX_ENTRIES_PER_READ {
                break;
            }
            let cost = 12 + entry.len();
            // The first entry goes out even when it alone exceeds the
            // budget (an entry may be up to 16 MiB), so a reader always
            // progresses; the client accepts answers up to 16 MiB + 40 bytes.
            if !entries.is_empty() && used + cost > budget {
                break;
            }
            used += cost;
            entries.push((seq, entry.clone()));
        }
        RingSlice::Entries { head, entries }
    }
}

// ── Channel registry ─────────────────────────────────────────────────────────

/// Keys ordered by a weight: finds the heaviest without a scan.  A key of
/// weight 0 is not held.
struct ByWeight<K: Ord + Clone>(BTreeSet<(u64, K)>);

impl<K: Ord + Clone> Default for ByWeight<K> {
    fn default() -> Self {
        Self(BTreeSet::new())
    }
}

impl<K: Ord + Clone> ByWeight<K> {
    /// The weight of `key` went from `old` to `new`.
    fn change(&mut self, key: &K, old: u64, new: u64) {
        if old == new {
            return;
        }
        if old > 0 {
            self.0.remove(&(old, key.clone()));
        }
        if new > 0 {
            self.0.insert((new, key.clone()));
        }
    }

    /// The key of the greatest weight; among equal ones the greatest key.
    fn heaviest(&self) -> Option<&K> {
        self.0.last().map(|(_, key)| key)
    }
}

/// The parts of a channel shared outside the registry lock: secret and wakeup.
pub(crate) struct ChannelShared {
    /// Access secret; zeroed on drop, never logged or copied out.
    secret: Zeroizing<[u8; 32]>,
    notify: Notify,
    /// How often [`ChannelRegistry::call`] ended the waiting reads.  Who looks at
    /// the list of replicas gets it with the list, and names it when it waits
    /// next: a call in between is not missed.
    calls: AtomicU64,
}

impl ChannelShared {
    fn new(secret: &[u8; 32]) -> Arc<Self> {
        let mut shared = Arc::new(Self {
            secret: Zeroizing::new([0u8; 32]),
            notify: Notify::new(),
            calls: AtomicU64::new(0),
        });
        // Write the secret straight into its heap slot: no stack copy of it
        // is moved around and left behind unzeroed.
        Arc::get_mut(&mut shared)
            .expect("a fresh Arc has one owner")
            .secret
            .copy_from_slice(secret);
        shared
    }
}

/// One channel inside the registry.
struct ChannelSlot {
    shared: Arc<ChannelShared>,
    /// Drawn anew when the channel is created and when its account's tokens
    /// are revoked; binds channel tokens.
    gen: u64,
    ring: Ring,
    /// Open challenge nonces and their issue time.
    nonces: HashMap<[u8; 32], Instant>,
    /// Registry tick of the last register, auth, ring or store request.
    last_used: u64,
    /// The time of that request.
    used_at: Instant,
}

/// The channels of one account.  It exists as long as it has one.
struct AccountRings {
    channels: HashMap<[u8; 32], ChannelSlot>,
    /// Channels by the counted bytes of their rings.
    by_bytes: ByWeight<[u8; 32]>,
    /// Counted bytes of all rings of the account.
    bytes: u64,
    /// Permits for concurrent ring reads.
    readers: Arc<Semaphore>,
}

/// Everything the limits need to see at once; behind one mutex.
///
/// What the registry gives up (entries, whole rings) is handed out to the
/// caller, who drops it after releasing the mutex: freeing up to
/// `max_bytes` of entries keeps no other channel waiting.
#[derive(Default)]
struct Inner {
    accounts: HashMap<Arc<str>, AccountRings>,
    /// Accounts by the counted bytes of their rings.
    by_bytes: ByWeight<Arc<str>>,
    /// Accounts by their number of channels.
    by_channels: ByWeight<Arc<str>>,
    /// All channels by last use, the longest unused one first.
    by_use: BTreeMap<u64, (Arc<str>, [u8; 32])>,
    /// Counted bytes of all rings.
    total_bytes: u64,
    /// Monotonic clock for last use and generations.
    tick: u64,
}

impl Inner {
    fn next_tick(&mut self) -> u64 {
        self.tick += 1;
        self.tick
    }

    fn account_bytes(&self, account: &str) -> u64 {
        self.accounts.get(account).map_or(0, |a| a.bytes)
    }

    fn channel_count(&self) -> usize {
        self.by_use.len()
    }

    /// The slot of a live binding (same account, id and generation).
    fn slot_mut(&mut self, b: &Binding) -> Option<&mut ChannelSlot> {
        self.accounts
            .get_mut(&b.account)?
            .channels
            .get_mut(&b.id)
            .filter(|s| s.gen == b.gen)
    }

    /// Mark channel `id` of `account` as used now.  `None` when there is none.
    fn mark_used(&mut self, account: &str, id: &[u8; 32]) -> Option<&mut ChannelSlot> {
        let now = self.next_tick();
        let slot = self.accounts.get_mut(account)?.channels.get_mut(id)?;
        let who = self.by_use.remove(&slot.last_used)?;
        self.by_use.insert(now, who);
        slot.last_used = now;
        slot.used_at = Instant::now();
        Some(slot)
    }

    /// [`mark_used`](Self::mark_used) for a live binding.
    fn use_binding(&mut self, b: &Binding) -> Result<&mut ChannelSlot, ChannelError> {
        if self.slot_mut(b).is_none() {
            return Err(ChannelError::Unauthorized);
        }
        self.mark_used(&b.account, &b.id).ok_or(ChannelError::Unauthorized)
    }

    /// Change the ring of channel `id` of `account` and keep the byte counts
    /// and their indexes in step.  `None` when there is no such channel.
    fn change_ring<R>(&mut self, account: &str, id: &[u8; 32], f: impl FnOnce(&mut Ring) -> R) -> Option<R> {
        let (name, _) = self.accounts.get_key_value(account)?;
        let name = Arc::clone(name);
        let acc = self.accounts.get_mut(account)?;
        let ring = &mut acc.channels.get_mut(id)?.ring;
        let before = ring.bytes;
        let out = f(ring);
        let after = ring.bytes;
        acc.by_bytes.change(id, before, after);
        let account_before = acc.bytes;
        acc.bytes = account_before - before + after;
        self.total_bytes = self.total_bytes - before + after;
        self.by_bytes.change(&name, account_before, acc.bytes);
        Some(out)
    }

    /// Take out the oldest entry of the channel of `account` that holds the
    /// most bytes.  `None` when the account holds no entry.
    fn evict_in(&mut self, account: &str) -> Option<Bytes> {
        let largest = *self.accounts.get(account)?.by_bytes.heaviest()?;
        self.change_ring(account, &largest, Ring::pop_front)?
    }

    /// Take out channel `id` of `account` with its ring.
    fn remove_channel(&mut self, account: &str, id: &[u8; 32]) -> Option<ChannelSlot> {
        // The ring goes with the channel: count it out first.
        let ring = self.change_ring(account, id, |ring| std::mem::replace(ring, Ring::new(ring.ring_id)))?;
        let (name, _) = self.accounts.get_key_value(account)?;
        let name = Arc::clone(name);
        let acc = self.accounts.get_mut(account)?;
        let mut slot = acc.channels.remove(id)?;
        slot.ring = ring;
        let left = acc.channels.len() as u64;
        self.by_channels.change(&name, left + 1, left);
        self.by_use.remove(&slot.last_used);
        if left == 0 {
            self.accounts.remove(account);
        }
        Some(slot)
    }

    /// The channel of `account` that is unused the longest.
    fn least_used_of(&self, account: &str) -> Option<[u8; 32]> {
        let channels = &self.accounts.get(account)?.channels;
        channels.iter().min_by_key(|(_, s)| s.last_used).map(|(id, _)| *id)
    }

    /// The channel that makes room for one of another account: the longest
    /// unused one of the account with the most channels, and when every
    /// account has one, the longest unused of all.
    fn least_needed(&self) -> Option<(Arc<str>, [u8; 32])> {
        let most = self.by_channels.heaviest()?;
        if self.accounts.get(most)?.channels.len() > 1 {
            return Some((Arc::clone(most), self.least_used_of(most)?));
        }
        self.by_use.values().next().cloned()
    }

    /// Take out the channels no request used for `idle`, at most
    /// [`MAX_EXPIRED_AT_ONCE`].
    fn expire(&mut self, idle: Duration, out: &mut Vec<ChannelSlot>) {
        for _ in 0..MAX_EXPIRED_AT_ONCE {
            let Some((account, id)) = self.by_use.values().next().cloned() else {
                return;
            };
            let Some(slot) = self.accounts.get(&account).and_then(|a| a.channels.get(&id)) else {
                return;
            };
            if slot.used_at.elapsed() < idle {
                return;
            }
            out.extend(self.remove_channel(&account, &id));
        }
    }
}

/// The channel a channel token was issued for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Binding {
    account: Arc<str>,
    id: [u8; 32],
    gen: u64,
}

impl Binding {
    /// The account the channel belongs to.
    pub(crate) fn account(&self) -> &str {
        &self.account
    }

    /// The id of the channel.
    pub(crate) fn id(&self) -> &[u8; 32] {
        &self.id
    }
}

/// A channel token's binding and expiry.
struct ChannelToken {
    binding: Binding,
    expires_at: Instant,
}

struct TokenTable {
    map: HashMap<[u8; 32], ChannelToken>,
    last_gc: Instant,
}

/// Why a registry operation failed; mapped to a status by the handlers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ChannelError {
    /// The account has no channel with this id (404).
    NotFound,
    /// The channel exists with another secret (409).
    Conflict,
    /// Unknown, used or expired nonce, wrong response, or a channel token
    /// that was revoked or whose channel is gone (401).
    Unauthorized,
    /// The entry exceeds `limit` (413).
    TooLarge {
        /// The limit in bytes.
        limit: u64,
    },
    /// The OS entropy source failed (500).
    Entropy,
}

/// All channels of the relay, keyed by account and channel id, and the
/// channel tokens.  RAM only.
pub(crate) struct ChannelRegistry {
    cfg: RingConfig,
    inner: Mutex<Inner>,
    tokens: Mutex<TokenTable>,
}

impl Default for ChannelRegistry {
    /// A registry with [`RingConfig::default`] (valid by construction; the
    /// tests check it).
    fn default() -> Self {
        Self::build(RingConfig::default())
    }
}

impl ChannelRegistry {
    /// An empty registry with the limits of `cfg`, after
    /// [`RingConfig::validate`].
    pub(crate) fn new(cfg: RingConfig) -> Result<Self, String> {
        cfg.validate()?;
        Ok(Self::build(cfg))
    }

    fn build(cfg: RingConfig) -> Self {
        Self {
            cfg,
            inner: Mutex::new(Inner::default()),
            tokens: Mutex::new(TokenTable {
                map: HashMap::new(),
                last_gc: Instant::now(),
            }),
        }
    }

    /// The ring limits.
    pub(crate) fn config(&self) -> &RingConfig {
        &self.cfg
    }

    /// Register channel `id` for `account` with `secret` (F-A2, TOFU per
    /// account).  `Ok(true)`: created with a new ring; `Ok(false)`: already
    /// registered with the same secret; [`ChannelError::Conflict`]: already
    /// registered with another secret.
    ///
    /// Channels unused for `idle_secs` are removed on the way.  At
    /// `channels_per_account` the account's least recently used channel
    /// makes room, at `max_channels` the least recently used one of the
    /// account with the most channels.
    pub(crate) fn register(
        &self,
        account: &str,
        id: &[u8; 32],
        secret: &[u8; 32],
    ) -> Result<bool, ChannelError> {
        // Drawn before anything is removed.
        let mut ring_id = [0u8; 16];
        fill_random(&mut ring_id)?;
        let mut removed = Vec::new();
        {
            let mut inner = self.inner.lock_recover();
            let known = inner.accounts.get(account).and_then(|a| a.channels.get(id));
            if let Some(slot) = known {
                if !ct_eq_32(&slot.shared.secret, secret) {
                    return Err(ChannelError::Conflict);
                }
                inner.mark_used(account, id);
                return Ok(false);
            }
            inner.expire(Duration::from_secs(self.cfg.idle_secs), &mut removed);
            let own = inner.accounts.get(account).map_or(0, |a| a.channels.len());
            if own >= self.cfg.channels_per_account {
                if let Some(lru) = inner.least_used_of(account) {
                    removed.extend(inner.remove_channel(account, &lru));
                }
            } else if inner.channel_count() >= self.cfg.max_channels {
                if let Some((other, lru)) = inner.least_needed() {
                    removed.extend(inner.remove_channel(&other, &lru));
                }
            }
            let now = inner.next_tick();
            let name: Arc<str> = match inner.accounts.get_key_value(account) {
                Some((name, _)) => Arc::clone(name),
                None => Arc::from(account),
            };
            let readers = self.cfg.readers_per_account;
            let acc = inner.accounts.entry(Arc::clone(&name)).or_insert_with(|| AccountRings {
                channels: HashMap::new(),
                by_bytes: ByWeight::default(),
                bytes: 0,
                readers: Arc::new(Semaphore::new(readers)),
            });
            acc.channels.insert(
                *id,
                ChannelSlot {
                    shared: ChannelShared::new(secret),
                    gen: now,
                    ring: Ring::new(ring_id),
                    nonces: HashMap::new(),
                    last_used: now,
                    used_at: Instant::now(),
                },
            );
            let count = acc.channels.len() as u64;
            inner.by_channels.change(&name, count - 1, count);
            inner.by_use.insert(now, (name, *id));
        }
        // Readers waiting on a removed channel wake up and answer 401.
        for slot in &removed {
            slot.shared.notify.notify_waiters();
        }
        Ok(true)
    }

    /// End every channel token and every open challenge of `account`; its
    /// channels and rings stay.  A running ring read of the account answers
    /// 401.
    pub(crate) fn revoke_tokens(&self, account: &str) {
        let mut inner = self.inner.lock_recover();
        // A generation no token was issued for yet.
        let gen = inner.next_tick();
        let Some(acc) = inner.accounts.get_mut(account) else {
            return;
        };
        for slot in acc.channels.values_mut() {
            slot.gen = gen;
            slot.nonces.clear();
            slot.shared.notify.notify_waiters();
        }
    }

    /// Issue a single-use nonce for channel `id` of `account`.
    pub(crate) fn challenge(&self, account: &str, id: &[u8; 32]) -> Result<[u8; 32], ChannelError> {
        let mut nonce = [0u8; 32];
        fill_random(&mut nonce)?;
        let mut inner = self.inner.lock_recover();
        let slot = inner
            .accounts
            .get_mut(account)
            .and_then(|a| a.channels.get_mut(id))
            .ok_or(ChannelError::NotFound)?;
        // Opportunistic GC keeps the map bounded under nonce spam.
        slot.nonces.retain(|_, t| t.elapsed() < NONCE_TTL);
        slot.nonces.insert(nonce, Instant::now());
        Ok(nonce)
    }

    /// Check `response` to `nonce` for channel `id` of `account`, consume the
    /// nonce (also on failure) and issue a channel token.
    pub(crate) fn auth(
        &self,
        account: &str,
        id: &[u8; 32],
        nonce: &[u8; 32],
        response: &[u8; 32],
    ) -> Result<String, ChannelError> {
        let binding = {
            let mut inner = self.inner.lock_recover();
            let slot = inner
                .accounts
                .get_mut(account)
                .and_then(|a| a.channels.get_mut(id))
                .ok_or(ChannelError::NotFound)?;
            match slot.nonces.remove(nonce) {
                Some(t) if t.elapsed() < NONCE_TTL => {}
                _ => return Err(ChannelError::Unauthorized), // unknown, replayed, or expired
            }
            let expected = channel_response(&slot.shared.secret, nonce);
            if !ct_eq_32(&expected, response) {
                return Err(ChannelError::Unauthorized);
            }
            let gen = inner.mark_used(account, id).ok_or(ChannelError::NotFound)?.gen;
            let (name, _) = inner.accounts.get_key_value(account).ok_or(ChannelError::NotFound)?;
            Binding {
                account: Arc::clone(name),
                id: *id,
                gen,
            }
        };
        let mut raw = [0u8; 32];
        fill_random(&mut raw)?;
        let token = hex::encode(raw);
        let now = Instant::now();
        let mut tokens = self.tokens.lock_recover();
        // Sweep expired tokens at most once per interval.
        if now.duration_since(tokens.last_gc) >= TOKEN_GC_INTERVAL {
            tokens.map.retain(|_, t| t.expires_at > now);
            tokens.last_gc = now;
        }
        tokens.map.insert(
            token_key(&token),
            ChannelToken {
                binding,
                expires_at: now + CHANNEL_TOKEN_TTL,
            },
        );
        Ok(token)
    }

    /// Resolve a raw channel token to its binding; `None` when unknown or
    /// expired (an expired token is evicted).  Whether it still opens the
    /// channel is checked by [`open`](Self::open), [`touch`](Self::touch)
    /// and [`post`](Self::post).
    pub(crate) fn token(&self, raw: &str) -> Option<Binding> {
        let key = token_key(raw);
        let mut tokens = self.tokens.lock_recover();
        let t = tokens.map.get(&key)?;
        if Instant::now() >= t.expires_at {
            tokens.map.remove(&key);
            return None;
        }
        Some(t.binding.clone())
    }

    /// Start a ring read: the channel must be live ([`ChannelError::Unauthorized`]
    /// otherwise); marks it used and returns its shared part and the
    /// account's reader permits.
    pub(crate) fn open(
        &self,
        b: &Binding,
    ) -> Result<(Arc<ChannelShared>, Arc<Semaphore>), ChannelError> {
        let mut inner = self.inner.lock_recover();
        let shared = Arc::clone(&inner.use_binding(b)?.shared);
        let readers = Arc::clone(&inner.accounts[&b.account].readers);
        Ok((shared, readers))
    }

    /// Check that the channel of `b` is live and mark it used;
    /// [`ChannelError::Unauthorized`] when it is gone.
    pub(crate) fn touch(&self, b: &Binding) -> Result<(), ChannelError> {
        self.inner.lock_recover().use_binding(b).map(|_| ())
    }

    /// End the reads that wait at the channel of `b`, without an entry: another
    /// replica is there, or stands elsewhere ([`crate::mediator`]).
    pub(crate) fn call(&self, b: &Binding) {
        if let Some(slot) = self.inner.lock_recover().slot_mut(b) {
            slot.shared.calls.fetch_add(1, Ordering::SeqCst);
            slot.shared.notify.notify_waiters();
        }
    }

    /// How often [`call`](Self::call) was used on the channel of `b`; a use of the
    /// channel, as [`touch`](Self::touch).
    fn calls(&self, b: &Binding) -> Result<u64, ChannelError> {
        Ok(self.inner.lock_recover().use_binding(b)?.shared.calls.load(Ordering::SeqCst))
    }

    /// Append `entry` to the ring of `b` under all limits (see the module
    /// documentation) and wake its readers.
    pub(crate) fn post(&self, b: &Binding, entry: Bytes) -> Result<u64, ChannelError> {
        let len = entry.len() as u64;
        // The 413 check compares the bare length (G-N2).
        if len > self.cfg.max_bytes {
            return Err(ChannelError::TooLarge {
                limit: self.cfg.max_bytes,
            });
        }
        // The byte limits count the entry with its bookkeeping.  An entry of
        // nearly `max_bytes` can therefore exceed the account limit by up to
        // `ENTRY_OVERHEAD` once everything older is gone; the loops below
        // stop when nothing is left to evict.
        let cost = cost(&entry);
        let mut evicted = Vec::new();
        let (seq, shared) = {
            let mut inner = self.inner.lock_recover();
            let shared = Arc::clone(&inner.use_binding(b)?.shared);
            // Entries per ring.
            while inner.slot_mut(b).is_some_and(|s| s.ring.entries.len() >= self.cfg.max_entries) {
                match inner.change_ring(&b.account, &b.id, Ring::pop_front).flatten() {
                    Some(old) => evicted.push(old),
                    None => break,
                }
            }
            // Ring bytes per account: its largest ring gives way.
            while inner.account_bytes(&b.account) + cost > self.cfg.max_bytes {
                match inner.evict_in(&b.account) {
                    Some(old) => evicted.push(old),
                    None => break,
                }
            }
            // Ring bytes of the relay: the account holding the most gives way.
            while inner.total_bytes + cost > self.cfg.total_bytes {
                let largest = inner.by_bytes.heaviest().cloned();
                match largest.and_then(|account| inner.evict_in(&account)) {
                    Some(old) => evicted.push(old),
                    None => break,
                }
            }
            let seq = inner
                .change_ring(&b.account, &b.id, |ring| ring.push_back(entry))
                .ok_or(ChannelError::Unauthorized)?;
            (seq, shared)
        };
        shared.notify.notify_waiters();
        drop(evicted);
        Ok(seq)
    }

    /// Read the ring of `b` from `from` on; [`ChannelError::Unauthorized`]
    /// when the channel is gone.  Returns the ring id with the slice.
    pub(crate) fn read(
        &self,
        b: &Binding,
        want: Option<[u8; 16]>,
        from: u64,
        budget: usize,
    ) -> Result<([u8; 16], RingSlice), ChannelError> {
        let mut inner = self.inner.lock_recover();
        let slot = inner.slot_mut(b).ok_or(ChannelError::Unauthorized)?;
        Ok((slot.ring.ring_id, slot.ring.read(want, from, budget)))
    }

    /// [`read`](Self::read); with nothing to return, wait up to `wait` for a
    /// post, a [`call`](Self::call) or the channel's removal.  `calls`: how many
    /// calls the reader knows of; with another number by now it does not wait.
    async fn read_wait(
        &self,
        b: &Binding,
        shared: &ChannelShared,
        want: Option<[u8; 16]>,
        from: u64,
        wait: Duration,
        calls: Option<u64>,
    ) -> Result<([u8; 16], RingSlice), ChannelError> {
        let deadline = tokio::time::Instant::now() + wait;
        let calls = calls.unwrap_or_else(|| shared.calls.load(Ordering::SeqCst));
        loop {
            // Register for the wakeup before looking at the ring, so a post
            // between the look and the wait is not missed.
            let mut notified = std::pin::pin!(shared.notify.notified());
            notified.as_mut().enable();
            let (ring_id, slice) = self.read(b, want, from, READ_RESPONSE_BUDGET)?;
            let nothing =
                matches!(&slice, RingSlice::Entries { entries, .. } if entries.is_empty());
            let called = shared.calls.load(Ordering::SeqCst) != calls;
            if !nothing || called || tokio::time::Instant::now() >= deadline {
                return Ok((ring_id, slice));
            }
            // At the deadline the next pass looks once more and answers.
            let _ = tokio::time::timeout_at(deadline, notified).await;
        }
    }

    #[cfg(test)]
    fn account_bytes(&self, account: &str) -> u64 {
        self.inner.lock_recover().account_bytes(account)
    }

    #[cfg(test)]
    fn total_bytes(&self) -> u64 {
        self.inner.lock_recover().total_bytes
    }

    #[cfg(test)]
    fn channel_count(&self) -> usize {
        self.inner.lock_recover().channel_count()
    }
}

/// The map key of a channel token: SHA-256 of the raw token.
fn token_key(raw: &str) -> [u8; 32] {
    Sha256::digest(raw.as_bytes()).into()
}

fn fill_random(buf: &mut [u8]) -> Result<(), ChannelError> {
    getrandom::fill(buf).map_err(|e| {
        tracing::error!(error = %e, "OS entropy source failed");
        ChannelError::Entropy
    })
}

// ── Handlers ─────────────────────────────────────────────────────────────────

/// The channel id and the operation in `/v1/ch/<hex64>/<op>`; the error is
/// the answer.
fn channel_path(path: &str) -> Result<([u8; 32], &str), (StatusCode, &'static str)> {
    let Some((id_hex, op)) = path.strip_prefix("/v1/ch/").and_then(|r| r.split_once('/')) else {
        return Err((StatusCode::NOT_FOUND, ""));
    };
    match parse_hex::<32>(id_hex) {
        Some(id) => Ok((id, op)),
        None => Err((StatusCode::BAD_REQUEST, "bad channel id")),
    }
}

/// Whether the request is a ring read, the one that waits
/// ([`read_ring`]); [`dispatch_channel`] serves the others.
pub(crate) fn is_ring_read(method: &Method, path: &str) -> bool {
    *method == Method::GET && matches!(channel_path(path), Ok((_, "ring")))
}

/// Serve `/v1/ch/<hex64>/…` but for ring reads (see the module
/// documentation).
pub(crate) fn dispatch_channel(
    method: &Method,
    path: &str,
    headers: &HeaderMap,
    body: Bytes,
    state: &AppState,
) -> Resp {
    let (id, op) = match channel_path(path) {
        Ok(found) => found,
        Err((status, why)) => return plain_err(status, why),
    };
    if let Some(route) = op.strip_prefix("store/") {
        return store_route(method, route, headers, body, state, &id);
    }
    match (method, op) {
        (&Method::POST, "register") => {
            let account = match account_of(state, headers) {
                Ok(a) => a,
                Err(status) => return plain_err(status, ""),
            };
            // Borrow the secret from the body; it is not copied here.
            let Ok(secret) = <&[u8; 32]>::try_from(body.as_ref()) else {
                return plain_err(StatusCode::BAD_REQUEST, "register body must be 32 bytes");
            };
            match state.channels.register(&account, &id, secret) {
                Ok(_) => empty_ok(),
                Err(e) => channel_err(e),
            }
        }
        (&Method::POST, "challenge") => {
            let account = match account_of(state, headers) {
                Ok(a) => a,
                Err(status) => return plain_err(status, ""),
            };
            match state.channels.challenge(&account, &id) {
                Ok(nonce) => bin_ok(nonce.to_vec()),
                Err(e) => channel_err(e),
            }
        }
        (&Method::POST, "auth") => {
            let account = match account_of(state, headers) {
                Ok(a) => a,
                Err(status) => return plain_err(status, ""),
            };
            if body.len() != 64 {
                return plain_err(StatusCode::BAD_REQUEST, "auth body must be 64 bytes");
            }
            let mut nonce = [0u8; 32];
            nonce.copy_from_slice(&body[..32]);
            let mut response = [0u8; 32];
            response.copy_from_slice(&body[32..]);
            match state.channels.auth(&account, &id, &nonce, &response) {
                Ok(token) => bin_ok(token.into_bytes()),
                Err(e) => channel_err(e),
            }
        }
        (&Method::POST, "ring") => {
            let binding = match channel_of(state, headers, &id) {
                Ok(b) => b,
                Err(status) => return plain_err(status, ""),
            };
            post_ring(state, &binding, body)
        }
        (&Method::GET, "replicas") => {
            let binding = match channel_of(state, headers, &id) {
                Ok(b) => b,
                Err(status) => return plain_err(status, ""),
            };
            // The count before the list: one that comes in between counts as new.
            match state.channels.calls(&binding) {
                Ok(calls) => bin_ok(state.mediator.replicas(&binding, calls)),
                Err(e) => channel_err(e),
            }
        }
        _ => plain_err(StatusCode::NOT_FOUND, ""),
    }
}

/// `GET /v1/ch/<hex64>/ring?from=N[&wait=S][&calls=C]`: waits for entries
/// without holding a thread.
pub(crate) async fn read_ring(path: &str, query: Option<&str>, headers: &HeaderMap, state: &AppState) -> Resp {
    let id = match channel_path(path) {
        Ok((id, _)) => id,
        Err((status, why)) => return plain_err(status, why),
    };
    let binding = match channel_of(state, headers, &id) {
        Ok(b) => b,
        Err(status) => return plain_err(status, ""),
    };
    let Some((from, wait, calls)) = parse_ring_query(query) else {
        return plain_err(StatusCode::BAD_REQUEST, "ring read needs from=N[&wait=S][&calls=C]");
    };
    let want = match headers.get(HEADER_RING_ID) {
        None => None,
        Some(v) => match v.to_str().ok().and_then(parse_hex::<16>) {
            Some(rid) => Some(rid),
            None => return plain_err(StatusCode::BAD_REQUEST, "bad x-sfs-ring-id"),
        },
    };
    let (shared, readers) = match state.channels.open(&binding) {
        Ok(o) => o,
        Err(e) => return channel_err(e),
    };
    // At most `readers_per_account` reads of one account at once.
    let Ok(_permit) = readers.try_acquire_owned() else {
        return plain_err(StatusCode::TOO_MANY_REQUESTS, "too many concurrent reads");
    };
    let wait = Duration::from_secs(u64::from(wait));
    match state.channels.read_wait(&binding, &shared, want, from, wait, calls).await {
        Ok((ring_id, RingSlice::Entries { head, entries })) => {
            bin_ok(ring::encode_entries_response(&ring_id, head, &entries))
        }
        Ok((ring_id, RingSlice::Gap { tail, head })) => {
            let (_, headers, body) = bin_ok(ring::encode_gap_response(&ring_id, tail, head));
            (StatusCode::GONE, headers, body)
        }
        Err(e) => channel_err(e),
    }
}

/// Append one entry: header check, size limits, kind-2 check, the reading
/// client, push.
fn post_ring(state: &AppState, binding: &Binding, body: Bytes) -> Resp {
    let channels = &state.channels;
    let cfg = channels.config();
    let kind = match ring::entry_header(&body) {
        Ok((kind, _)) => kind,
        Err(_) => return plain_err(StatusCode::BAD_REQUEST, "broken ring entry header"),
    };
    let len = body.len() as u64;
    // For kind 1 the direct limit is checked first and named in the
    // 413 body; every other kind is bounded by `max_bytes` alone.
    if kind == EntryKind::Change && len > cfg.direct_limit() {
        return sync_err(SyncError::EntryTooLarge {
            limit: cfg.direct_limit(),
        });
    }
    if len > cfg.max_bytes {
        return sync_err(SyncError::EntryTooLarge {
            limit: cfg.max_bytes,
        });
    }
    // Kind 2 must carry no blocks: the only body the relay reads in full.
    if kind == EntryKind::ChangeDirect && ring::decode_entry(&body).is_err() {
        return plain_err(StatusCode::BAD_REQUEST, "broken kind-2 ring entry");
    }
    // F-A6: the reading client takes the entry first; a failure keeps it out
    // of the ring.  The switch stays as it is until the entry is in the ring:
    // whatever is posted after it was switched on is in the copy, too.
    let posted = state.with_reader(&binding.account, |copy| {
        if let Some(refused) = copy.and_then(|copy| ingest(state, copy, binding, &body)) {
            return refused;
        }
        // Own exactly the entry's bytes: the request buffer may hold more.
        match channels.post(binding, Bytes::copy_from_slice(&body)) {
            Ok(seq) => bin_ok(seq.to_le_bytes().to_vec()),
            Err(e) => channel_err(e),
        }
    });
    posted.unwrap_or_else(|e| switch_unreadable(&e))
}

fn switch_unreadable(e: &SyncError) -> Resp {
    tracing::error!(error = %e, "reading client: switch unreadable");
    plain_err(StatusCode::INTERNAL_SERVER_ERROR, "store error")
}

/// Hand the entry `body` to the account's copy at the reading client.
///
/// Runs before the entry goes into the ring and without the registry lock.
/// `None`: taken.  `Some` is the answer, and
/// the entry stays out of the ring: 401 for a channel that is gone, 400 for
/// an entry that does not decode, 409 for a Writer-Set the store's downgrade
/// guard refuses and for a key grant the store refuses (no Writer-Set
/// stored, not signed by its owner; grant v3), 507 when the account's share
/// of the disk is used up, 500 for any other failure.
fn ingest(state: &AppState, copy: AccountCopy<'_>, binding: &Binding, body: &[u8]) -> Option<Resp> {
    // A token whose channel was removed ingests nothing.
    if let Err(e) = state.channels.touch(binding) {
        return Some(channel_err(e));
    }
    let Ok(entry) = ring::decode_entry(body) else {
        return Some(plain_err(StatusCode::BAD_REQUEST, "broken ring entry"));
    };
    let key = reader_account_key(&binding.account, &binding.id);
    let taken = copy.write(&key, body.len(), |store| reader::ingest(store, &key, &entry));
    match taken.and_then(|result| result.map_err(ReaderError::from)) {
        Ok(()) => None,
        Err(ReaderError::Store(SyncError::WriterSetDowngrade(_))) => Some(plain_err(
            StatusCode::CONFLICT,
            "writer set refused by the reading client",
        )),
        Err(ReaderError::Store(SyncError::GrantRefused(_))) => Some(plain_err(
            StatusCode::CONFLICT,
            "key grant refused by the reading client",
        )),
        Err(e) => Some(reader_err(e)),
    }
}

fn reader_err(e: ReaderError) -> Resp {
    match e {
        ReaderError::Full => plain_err(StatusCode::INSUFFICIENT_STORAGE, "SFS_READER_BYTES"),
        ReaderError::Store(e) => {
            tracing::error!(error = %e, "reading client: store failed");
            plain_err(StatusCode::INTERNAL_SERVER_ERROR, "reading client")
        }
    }
}

/// `/v1/ch/<hex64>/store/<route>`: the data route `/v1/<route>` of the
/// reading client under the storage key [`reader_account_key`] of the
/// binding's account and id.
///
/// A channel token for exactly this id (401) and the rate of the channel's
/// account (429), a live channel (401), then the reading client switched on
/// for that account (404 otherwise), and for a write room in the account's
/// share (507).
fn store_route(
    method: &Method,
    route: &str,
    headers: &HeaderMap,
    body: Bytes,
    state: &AppState,
    id: &[u8; 32],
) -> Resp {
    let binding = match channel_of(state, headers, id) {
        Ok(b) => b,
        Err(status) => return plain_err(status, ""),
    };
    if let Err(e) = state.channels.touch(&binding) {
        return channel_err(e);
    }
    let key = reader_account_key(&binding.account, &binding.id);
    let path = format!("/v1/{route}");
    let served = state.with_reader(&binding.account, |copy| {
        let Some(copy) = copy else {
            return plain_err(StatusCode::NOT_FOUND, "reading client off");
        };
        let len = body.len();
        let serve = |store: &mut EngineStore| dispatch_store(store, &key, method, &path, headers, body);
        let answer = if store_routes::writes(method, &path) {
            copy.write(&key, len, serve)
        } else {
            copy.read(&key, serve).map_err(ReaderError::from)
        };
        answer.unwrap_or_else(reader_err)
    });
    served.unwrap_or_else(|e| switch_unreadable(&e))
}

/// Account-token routes: password-scoped token (401), then the account's
/// rate (429).  The error is the status to answer with.
fn account_of(state: &AppState, headers: &HeaderMap) -> Result<String, StatusCode> {
    let Some(account) = authed_account(state, headers) else {
        return Err(StatusCode::UNAUTHORIZED);
    };
    if !state.check_account_rate(&account) {
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    Ok(account)
}

/// Ring routes: a channel token for exactly this id (401), then the rate of
/// the channel's account (429).  The error is the status to answer with.
/// Whether the channel still exists is checked when it is used.
fn channel_of(state: &AppState, headers: &HeaderMap, id: &[u8; 32]) -> Result<Binding, StatusCode> {
    let raw = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));
    let Some(binding) = raw.and_then(|raw| state.channels.token(raw)) else {
        return Err(StatusCode::UNAUTHORIZED);
    };
    if binding.id != *id {
        return Err(StatusCode::UNAUTHORIZED);
    }
    if !state.check_account_rate(&binding.account) {
        return Err(StatusCode::TOO_MANY_REQUESTS);
    }
    Ok(binding)
}

fn channel_err(e: ChannelError) -> Resp {
    match e {
        ChannelError::NotFound => plain_err(StatusCode::NOT_FOUND, ""),
        ChannelError::Conflict => plain_err(
            StatusCode::CONFLICT,
            "channel registered with another secret",
        ),
        ChannelError::Unauthorized => plain_err(StatusCode::UNAUTHORIZED, ""),
        ChannelError::TooLarge { limit } => sync_err(SyncError::EntryTooLarge { limit }),
        ChannelError::Entropy => plain_err(StatusCode::INTERNAL_SERVER_ERROR, "entropy"),
    }
}

/// `from=N` (required), `wait=S` (optional, default 0, capped at 30) and
/// `calls=C` (optional: the count of the list of replicas).  Other keys are ignored; a later key overrides an earlier one.
fn parse_ring_query(query: Option<&str>) -> Option<(u64, u32, Option<u64>)> {
    let mut from = None;
    let mut wait = 0u32;
    let mut calls = None;
    for pair in query.unwrap_or("").split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=')?;
        match k {
            "from" => from = Some(v.parse::<u64>().ok()?),
            "calls" => calls = Some(v.parse::<u64>().ok()?),
            "wait" => {
                wait = v.parse::<u64>().ok()?.min(u64::from(MAX_WAIT_SECS)) as u32;
            }
            _ => {}
        }
    }
    Some((from?, wait, calls))
}

/// Exactly `2 * N` hex digits into `[u8; N]`.
fn parse_hex<const N: usize>(s: &str) -> Option<[u8; N]> {
    if s.len() != 2 * N {
        return None;
    }
    hex::decode(s).ok()?.try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: u64 = 1 << 20;

    fn b(n: usize, fill: u8) -> Bytes {
        Bytes::from(vec![fill; n])
    }

    fn entries_of(slice: &RingSlice) -> Vec<u64> {
        match slice {
            RingSlice::Entries { entries, .. } => entries.iter().map(|(s, _)| *s).collect(),
            RingSlice::Gap { .. } => panic!("expected entries, got {slice:?}"),
        }
    }

    /// A ring holding entries `1..=n` of 8 bytes each.
    fn ring_of(n: u64, id: u8) -> Ring {
        let mut r = Ring::new([id; 16]);
        for i in 1..=n {
            assert_eq!(r.push_back(b(8, i as u8)), i);
        }
        r
    }

    fn cfg(max_bytes: u64, max_entries: usize) -> RingConfig {
        RingConfig {
            max_bytes,
            max_entries,
            ..RingConfig::default()
        }
    }

    /// register, challenge, auth → the binding of the issued token.
    fn join(reg: &ChannelRegistry, account: &str, id: &[u8; 32], secret: &[u8; 32]) -> Binding {
        reg.register(account, id, secret).expect("register");
        let nonce = reg.challenge(account, id).expect("challenge");
        let token = reg
            .auth(account, id, &nonce, &channel_response(secret, &nonce))
            .expect("auth");
        reg.token(&token).expect("token")
    }

    /// Numbers held by the ring of `b` (number 0 is a gap that names the tail).
    fn held(reg: &ChannelRegistry, b: &Binding) -> Vec<u64> {
        let (_, slice) = reg.read(b, None, 0, usize::MAX).expect("live channel");
        let RingSlice::Gap { tail, .. } = slice else {
            panic!("0 lies below every tail, got {slice:?}")
        };
        entries_of(&reg.read(b, None, tail, usize::MAX).expect("live channel").1)
    }

    /// Counted size of a 300 000-byte entry (length plus bookkeeping).
    const E: u64 = 300_000 + ENTRY_OVERHEAD;

    #[test]
    fn ring_evicts_by_bytes_and_count() {
        // Bytes: 1 MiB per account, 300 000-byte entries → three fit.
        let reg = ChannelRegistry::new(cfg(MIB, 16)).unwrap();
        let ch = join(&reg, "alice", &[1; 32], &[1; 32]);
        for want in 1..=3 {
            assert_eq!(reg.post(&ch, b(300_000, 1)), Ok(want));
        }
        assert_eq!(reg.account_bytes("alice"), 3 * E);
        assert_eq!(reg.post(&ch, b(300_000, 1)), Ok(4));
        assert_eq!(held(&reg, &ch), vec![2, 3, 4]);
        assert_eq!(reg.account_bytes("alice"), 3 * E);
        // max_bytes − ENTRY_OVERHEAD fills the account exactly and evicts
        // everything older.
        let full = (MIB - ENTRY_OVERHEAD) as usize;
        assert_eq!(reg.post(&ch, b(full, 2)), Ok(5));
        assert_eq!(held(&reg, &ch), vec![5]);
        assert_eq!(reg.account_bytes("alice"), MIB);
        // Exactly max_bytes passes the 413 check (bare length, G-N2); alone in
        // the account it exceeds the limit by its bookkeeping.
        assert_eq!(reg.post(&ch, b(MIB as usize, 3)), Ok(6));
        assert_eq!(held(&reg, &ch), vec![6]);
        assert_eq!(reg.account_bytes("alice"), MIB + ENTRY_OVERHEAD);
        // One byte more is refused and changes nothing.
        assert_eq!(
            reg.post(&ch, b(MIB as usize + 1, 0)),
            Err(ChannelError::TooLarge { limit: MIB })
        );
        assert_eq!(held(&reg, &ch), vec![6]);

        // Count: 16 entries per ring, bytes plenty.
        let ch = join(&reg, "bob", &[2; 32], &[2; 32]);
        for _ in 0..20 {
            reg.post(&ch, b(1, 0)).unwrap();
        }
        assert_eq!(held(&reg, &ch), (5..=20).collect::<Vec<_>>());
        assert_eq!(reg.account_bytes("bob"), 16 * (1 + ENTRY_OVERHEAD));
        assert_eq!(
            reg.total_bytes(),
            MIB + ENTRY_OVERHEAD + 16 * (1 + ENTRY_OVERHEAD)
        );
    }

    #[test]
    fn ring_gap_below_tail() {
        let mut r = ring_of(6, 3);
        r.pop_front();
        r.pop_front();
        assert_eq!((r.tail(), r.head, r.entries.len(), r.bytes), (3, 6, 4, 4 * (8 + ENTRY_OVERHEAD)));
        assert_eq!(
            r.read(None, 1, usize::MAX),
            RingSlice::Gap { tail: 3, head: 6 }
        );
        assert_eq!(
            r.read(None, 2, usize::MAX),
            RingSlice::Gap { tail: 3, head: 6 }
        );
        assert_eq!(entries_of(&r.read(None, 3, usize::MAX)), vec![3, 4, 5, 6]);
        // Number 0 never exists; it lies below every tail.
        assert_eq!(
            r.read(None, 0, usize::MAX),
            RingSlice::Gap { tail: 3, head: 6 }
        );
        let empty = Ring::new([3; 16]);
        assert_eq!(
            empty.read(None, 0, usize::MAX),
            RingSlice::Gap { tail: 1, head: 0 }
        );
    }

    #[test]
    fn ring_id_mismatch_is_gap() {
        let r = ring_of(2, 4);
        assert_eq!(
            r.read(Some([5; 16]), 1, usize::MAX),
            RingSlice::Gap { tail: 1, head: 2 }
        );
        // Also past the head: the id is checked first.
        assert_eq!(
            r.read(Some([5; 16]), 3, usize::MAX),
            RingSlice::Gap { tail: 1, head: 2 }
        );
        assert_eq!(
            entries_of(&r.read(Some([4; 16]), 1, usize::MAX)),
            vec![1, 2]
        );
    }

    /// `from > head` gives the empty list and the head.
    #[test]
    fn ring_read_past_head_is_empty() {
        let r = Ring::new([6; 16]);
        assert_eq!(
            r.read(None, 1, usize::MAX),
            RingSlice::Entries {
                head: 0,
                entries: vec![]
            }
        );
        let r = ring_of(2, 6);
        for from in [3, 4, u64::MAX] {
            assert_eq!(
                r.read(None, from, usize::MAX),
                RingSlice::Entries {
                    head: 2,
                    entries: vec![]
                },
                "from {from}"
            );
        }
    }

    #[test]
    fn read_stops_at_budget_but_returns_one() {
        let mut r = Ring::new([7; 16]);
        for _ in 1..=4 {
            r.push_back(b(100, 1));
        }
        // 2 × (12 + 100) fits 230, a third does not.
        assert_eq!(entries_of(&r.read(None, 1, 230)), vec![1, 2]);
        // A budget below one entry still returns that entry.
        assert_eq!(entries_of(&r.read(None, 3, 10)), vec![3]);
        let RingSlice::Entries { entries, .. } = r.read(None, 4, usize::MAX) else {
            panic!("entries")
        };
        assert_eq!(entries[0].1, b(100, 1));
    }

    /// W-N1: at most `MAX_ENTRIES_PER_READ` entries per answer; the reader
    /// continues from the next number.
    #[test]
    fn read_caps_entries_per_response() {
        let mut r = Ring::new([8; 16]);
        for _ in 1..=1500 {
            r.push_back(b(1, 0));
        }
        let first = entries_of(&r.read(None, 1, READ_RESPONSE_BUDGET));
        assert_eq!(first.len(), MAX_ENTRIES_PER_READ);
        assert_eq!(first, (1..=1024).collect::<Vec<_>>());
        let second = entries_of(&r.read(None, 1025, READ_RESPONSE_BUDGET));
        assert_eq!(second.len(), 476);
        assert_eq!(second, (1025..=1500).collect::<Vec<_>>());
    }

    #[test]
    fn direct_limit_is_min_of_pct_and_body() {
        let body = crate::config::MAX_BODY_BYTES as u64;
        // Default: 25 % of 256 MiB = 64 MiB, capped at 16 MiB.
        assert_eq!(RingConfig::default().direct_limit(), body);
        let cfg = |max_bytes: u64, direct_pct: u8| RingConfig {
            max_bytes,
            direct_pct,
            ..RingConfig::default()
        };
        assert_eq!(cfg(8 * MIB, 25).direct_limit(), 2 * MIB);
        assert_eq!(cfg(64 * MIB, 25).direct_limit(), body);
        assert_eq!(cfg(MIB, 100).direct_limit(), MIB);
        assert_eq!(cfg(MIB, 1).direct_limit(), MIB / 100);
        // No overflow at the top.
        assert_eq!(cfg(u64::MAX, 100).direct_limit(), body);
    }

    /// The registry refuses an invalid configuration.
    #[test]
    fn registry_validates_config() {
        assert!(ChannelRegistry::new(RingConfig::default()).is_ok());
        assert!(ChannelRegistry::new(cfg(MIB - 1, 16)).is_err());
        assert!(ChannelRegistry::new(RingConfig {
            total_bytes: MIB,
            max_bytes: 2 * MIB,
            ..RingConfig::default()
        })
        .is_err());
        assert_eq!(ChannelRegistry::default().config(), &RingConfig::default());
    }

    #[test]
    fn register_is_tofu_per_account() {
        let reg = ChannelRegistry::default();
        let id = [0x11; 32];
        assert_eq!(reg.register("alice", &id, &[1; 32]), Ok(true));
        assert_eq!(reg.register("alice", &id, &[1; 32]), Ok(false));
        assert_eq!(
            reg.register("alice", &id, &[2; 32]),
            Err(ChannelError::Conflict)
        );
        // Another account holds its own channel under the same id.
        let alice = join(&reg, "alice", &id, &[1; 32]);
        let bob = join(&reg, "bob", &id, &[2; 32]);
        assert_ne!(alice.gen, bob.gen);
        let ring_id = |b: &Binding| reg.read(b, None, 1, 0).unwrap().0;
        assert_ne!(ring_id(&alice), ring_id(&bob));
        assert_eq!(reg.challenge("carol", &id), Err(ChannelError::NotFound));
        assert_eq!(reg.channel_count(), 2);
    }

    #[test]
    fn nonce_is_single_use_and_bound_to_channel() {
        let reg = ChannelRegistry::default();
        let (id, other) = ([0x21; 32], [0x22; 32]);
        let secret = [0x5E; 32];
        assert_eq!(reg.challenge("alice", &id), Err(ChannelError::NotFound));
        reg.register("alice", &id, &secret).unwrap();
        reg.register("alice", &other, &secret).unwrap();

        let nonce = reg.challenge("alice", &id).unwrap();
        let resp = channel_response(&secret, &nonce);
        // A nonce of one channel does not open another.
        assert_eq!(
            reg.auth("alice", &other, &nonce, &resp),
            Err(ChannelError::Unauthorized)
        );
        let token = reg.auth("alice", &id, &nonce, &resp).unwrap();
        assert_eq!(token.len(), 64);
        let binding = reg.token(&token).unwrap();
        assert_eq!((&*binding.account, binding.id), ("alice", id));
        // Replay of the used nonce.
        assert_eq!(
            reg.auth("alice", &id, &nonce, &resp),
            Err(ChannelError::Unauthorized)
        );

        // A wrong response consumes the nonce too.
        let nonce = reg.challenge("alice", &id).unwrap();
        assert_eq!(
            reg.auth("alice", &id, &nonce, &[0; 32]),
            Err(ChannelError::Unauthorized)
        );
        let resp = channel_response(&secret, &nonce);
        assert_eq!(
            reg.auth("alice", &id, &nonce, &resp),
            Err(ChannelError::Unauthorized)
        );

        assert!(reg.token("00").is_none());
    }

    /// A nonce opens the channel for `NONCE_TTL`, a channel token holds for
    /// `CHANNEL_TOKEN_TTL`; an expired token leaves the map when it is used.
    /// (The clock is not moved: the stored times are.)
    #[test]
    fn nonce_and_channel_token_expire() {
        let reg = ChannelRegistry::default();
        let (id, secret) = ([0x21; 32], [0x5E; 32]);
        reg.register("alice", &id, &secret).unwrap();
        let ago = |d: Duration| Instant::now().checked_sub(d).expect("the clock reaches back that far");
        let auth_aged = |age: Duration| {
            let nonce = reg.challenge("alice", &id).unwrap();
            {
                let mut inner = reg.inner.lock_recover();
                let slot = inner.accounts.get_mut("alice").unwrap().channels.get_mut(&id).unwrap();
                slot.nonces.insert(nonce, ago(age));
            }
            reg.auth("alice", &id, &nonce, &channel_response(&secret, &nonce))
        };
        assert_eq!(auth_aged(NONCE_TTL), Err(ChannelError::Unauthorized), "an expired nonce");
        let token = auth_aged(NONCE_TTL / 2).expect("a nonce within its time");

        let set_expiry = |at: Instant| {
            reg.tokens.lock_recover().map.get_mut(&token_key(&token)).expect("the token").expires_at = at;
        };
        let left = reg.tokens.lock_recover().map[&token_key(&token)].expires_at.duration_since(Instant::now());
        assert!(left <= CHANNEL_TOKEN_TTL && left > CHANNEL_TOKEN_TTL / 2, "issued for its time: {left:?}");
        set_expiry(Instant::now() + Duration::from_secs(60));
        assert!(reg.token(&token).is_some(), "before the end");
        set_expiry(Instant::now());
        assert!(reg.token(&token).is_none(), "an expired token");
        assert!(reg.tokens.lock_recover().map.is_empty(), "and it is gone");
    }

    /// The rings of one account hold at most `max_bytes` together; the
    /// largest ring's oldest entry goes first, whichever channel posts.
    #[test]
    fn account_bytes_bound_across_channels() {
        let reg = ChannelRegistry::new(cfg(MIB, 16)).unwrap();
        let a1 = join(&reg, "alice", &[1; 32], &[1; 32]);
        let a2 = join(&reg, "alice", &[2; 32], &[2; 32]);
        let bob = join(&reg, "bob", &[1; 32], &[3; 32]);
        reg.post(&a1, b(300_000, 1)).unwrap(); // a1#1
        reg.post(&a2, b(300_000, 2)).unwrap(); // a2#1
        reg.post(&a2, b(300_000, 3)).unwrap(); // a2#2
        reg.post(&bob, b(300_000, 9)).unwrap();
        assert_eq!(reg.account_bytes("alice"), 3 * E);
        // 4 × E > 1 MiB: a2 holds the most and gives way, though a1 posts and
        // a1#1 is older; bob is untouched.
        reg.post(&a1, b(300_000, 4)).unwrap(); // a1#2
        assert_eq!(held(&reg, &a1), vec![1, 2]);
        assert_eq!(held(&reg, &a2), vec![2]);
        assert_eq!(reg.account_bytes("alice"), 3 * E);
        assert_eq!(held(&reg, &bob), vec![1]);
        // Next: a1 holds the most.
        reg.post(&a1, b(300_000, 5)).unwrap(); // a1#3
        assert_eq!(held(&reg, &a1), vec![2, 3]);
        assert_eq!(held(&reg, &a2), vec![2]);
        assert!(reg.account_bytes("alice") <= MIB);
        assert_eq!(reg.total_bytes(), 4 * E);
        // The evicted number is a gap for a reader.
        assert_eq!(
            reg.read(&a2, None, 1, usize::MAX).unwrap().1,
            RingSlice::Gap { tail: 2, head: 2 }
        );
    }

    /// A channel into which a whole container is published (after a re-key)
    /// pushes out its own entries: the small ring beside it stays whole.
    #[test]
    fn a_large_ring_does_not_push_out_a_small_one() {
        let reg = ChannelRegistry::new(cfg(MIB, 65536)).unwrap();
        let small = join(&reg, "alice", &[1; 32], &[1; 32]);
        let large = join(&reg, "alice", &[2; 32], &[2; 32]);
        for _ in 0..20 {
            reg.post(&small, b(1000, 1)).unwrap();
        }
        for _ in 0..500 {
            reg.post(&large, b(10_000, 2)).unwrap();
        }
        assert_eq!(held(&reg, &small), (1..=20).collect::<Vec<_>>());
        assert_eq!(held(&reg, &large).last(), Some(&500));
        assert!(held(&reg, &large).len() > 90);
        assert!(reg.account_bytes("alice") <= MIB);
    }

    /// Above `total_bytes`, the account holding the most bytes gives
    /// way; the post is accepted.
    #[test]
    fn global_bytes_evict_largest_account() {
        let reg = ChannelRegistry::new(RingConfig {
            max_bytes: MIB,
            total_bytes: 2 * MIB,
            ..RingConfig::default()
        })
        .unwrap();
        let alice = join(&reg, "alice", &[1; 32], &[1; 32]);
        let bob = join(&reg, "bob", &[1; 32], &[2; 32]);
        let carol = join(&reg, "carol", &[1; 32], &[3; 32]);
        for _ in 0..3 {
            reg.post(&alice, b(300_000, 1)).unwrap();
        }
        for _ in 0..2 {
            reg.post(&bob, b(300_000, 2)).unwrap();
        }
        reg.post(&carol, b(300_000, 3)).unwrap();
        assert_eq!(reg.total_bytes(), 6 * E);
        // 7 × E > 2 MiB: alice (3 × E) is the largest and gives way.
        assert_eq!(reg.post(&carol, b(300_000, 3)), Ok(2));
        assert_eq!(held(&reg, &alice), vec![2, 3]);
        assert_eq!(held(&reg, &bob), vec![1, 2]);
        assert_eq!(held(&reg, &carol), vec![1, 2]);
        assert_eq!(reg.total_bytes(), 6 * E);
        assert!(reg.total_bytes() <= 2 * MIB);
        // Next: alice, bob and carol hold 2 × E each → a tie; the later name
        // in the index ("carol") gives way, the post still lands.
        assert_eq!(reg.post(&bob, b(300_000, 2)), Ok(3));
        assert_eq!(held(&reg, &carol), vec![2]);
        assert_eq!(held(&reg, &bob), vec![1, 2, 3]);
        assert_eq!(reg.total_bytes(), 6 * E);
    }

    /// Registering past `channels_per_account` removes the account's
    /// least recently used channel; its token no longer opens anything.
    #[test]
    fn channel_lru_removes_least_recently_used() {
        let reg = ChannelRegistry::new(RingConfig {
            channels_per_account: 2,
            ..RingConfig::default()
        })
        .unwrap();
        let c1 = join(&reg, "alice", &[1; 32], &[1; 32]);
        let c2 = join(&reg, "alice", &[2; 32], &[2; 32]);
        reg.post(&c2, b(10, 2)).unwrap();
        // Use c1 after c2: c2 is the least recently used.
        reg.open(&c1).unwrap();
        assert_eq!(reg.register("alice", &[3; 32], &[3; 32]), Ok(true));
        assert_eq!(reg.open(&c2).err(), Some(ChannelError::Unauthorized));
        assert_eq!(reg.post(&c2, b(1, 0)), Err(ChannelError::Unauthorized));
        assert_eq!(
            reg.challenge("alice", &[2; 32]),
            Err(ChannelError::NotFound)
        );
        assert!(reg.open(&c1).is_ok());
        assert_eq!(reg.account_bytes("alice"), 0, "c2's bytes left with it");
        assert_eq!(reg.channel_count(), 2);
        // Registered again, the id is a new channel; the old token stays dead.
        let c2b = join(&reg, "alice", &[2; 32], &[2; 32]);
        assert_ne!(c2b.gen, c2.gen);
        assert_eq!(reg.open(&c2).err(), Some(ChannelError::Unauthorized));
        assert!(reg.open(&c2b).is_ok());
    }

    /// Past `max_channels`, the account with the most channels loses its least
    /// recently used one; when every account has one, the least recently used
    /// of all goes.  An account at its own limit replaces its own.
    #[test]
    fn global_channel_cap_makes_room() {
        let reg = ChannelRegistry::new(RingConfig {
            max_channels: 4,
            channels_per_account: 3,
            ..RingConfig::default()
        })
        .unwrap();
        let live = |account: &str, id: u8| reg.challenge(account, &[id; 32]).is_ok();
        assert_eq!(reg.register("bob", &[1; 32], &[1; 32]), Ok(true));
        for id in 1..=3 {
            assert_eq!(reg.register("alice", &[id; 32], &[1; 32]), Ok(true));
        }
        // Re-registering an existing channel is no new slot.
        assert_eq!(reg.register("alice", &[1; 32], &[1; 32]), Ok(false));
        // bob's channel is the oldest, but alice has the most: her least
        // recently used one is 2.
        assert_eq!(reg.register("carol", &[1; 32], &[1; 32]), Ok(true));
        assert_eq!(reg.channel_count(), 4);
        assert!(live("bob", 1) && live("carol", 1));
        assert_eq!([1, 2, 3].map(|id| live("alice", id)), [true, false, true]);
        assert_eq!(reg.register("dave", &[1; 32], &[1; 32]), Ok(true));
        assert_eq!([1, 2, 3].map(|id| live("alice", id)), [true, false, false]);
        // One channel each: the least recently used of all goes.
        assert_eq!(reg.register("erin", &[1; 32], &[1; 32]), Ok(true));
        assert!(!live("bob", 1));
        assert!(live("alice", 1) && live("carol", 1) && live("dave", 1) && live("erin", 1));
        assert_eq!(reg.channel_count(), 4);
        assert_eq!(reg.inner.lock_recover().accounts.len(), 4, "bob's entry is gone with his channel");
    }

    /// A channel nobody used for `idle_secs` goes with the next `register`,
    /// whoever registers.
    #[test]
    fn idle_channels_expire() {
        let idle = RingConfig::default().idle_secs;
        let reg = ChannelRegistry::default();
        let old = join(&reg, "alice", &[1; 32], &[1; 32]);
        reg.post(&old, b(10, 1)).unwrap();
        let used = join(&reg, "alice", &[2; 32], &[2; 32]);
        let age = |b: &Binding, secs: u64| {
            let at = Instant::now().checked_sub(Duration::from_secs(secs));
            // A machine that runs for less than the time cannot show it.
            at.map(|at| reg.inner.lock_recover().slot_mut(b).unwrap().used_at = at).is_some()
        };
        if !age(&old, idle) {
            return;
        }
        assert!(age(&used, idle - 60));
        reg.register("bob", &[1; 32], &[1; 32]).unwrap();
        assert_eq!(reg.touch(&old), Err(ChannelError::Unauthorized), "expired");
        assert_eq!(reg.touch(&used), Ok(()), "not yet");
        assert_eq!((reg.channel_count(), reg.total_bytes()), (2, 0));
        // The use counts from now on.
        reg.register("bob", &[2; 32], &[1; 32]).unwrap();
        assert_eq!(reg.touch(&used), Ok(()));
    }

    /// Revoking an account's tokens ends its channel tokens and challenges;
    /// the rings stay, a new join reads on, other accounts notice nothing.
    #[test]
    fn revoked_tokens_open_nothing() {
        let reg = ChannelRegistry::default();
        let (id, secret) = ([1; 32], [7; 32]);
        let old = join(&reg, "alice", &id, &secret);
        let other = join(&reg, "alice", &[2; 32], &secret);
        let bob = join(&reg, "bob", &id, &secret);
        reg.post(&old, b(10, 1)).unwrap();
        let nonce = reg.challenge("alice", &id).unwrap();
        reg.revoke_tokens("alice");
        for gone in [&old, &other] {
            assert_eq!(reg.touch(gone), Err(ChannelError::Unauthorized));
            assert_eq!(reg.post(gone, b(1, 0)), Err(ChannelError::Unauthorized));
            assert!(reg.read(gone, None, 1, usize::MAX).is_err());
        }
        assert_eq!(
            reg.auth("alice", &id, &nonce, &channel_response(&secret, &nonce)),
            Err(ChannelError::Unauthorized),
            "a challenge from before"
        );
        assert_eq!(reg.touch(&bob), Ok(()));
        let new = join(&reg, "alice", &id, &secret);
        assert_eq!(held(&reg, &new), vec![1], "the ring stayed");
        assert_eq!(reg.post(&new, b(1, 0)), Ok(2));
        reg.revoke_tokens("nobody");
    }

    /// The counts and indexes agree with the rings after many posts, joins
    /// and removals under tight limits.
    #[test]
    fn counts_agree_with_the_rings() {
        let reg = ChannelRegistry::new(RingConfig {
            max_bytes: MIB,
            total_bytes: 2 * MIB,
            max_entries: 16,
            channels_per_account: 3,
            max_channels: 7,
            ..RingConfig::default()
        })
        .unwrap();
        let mut x = 0x9E37_79B9u32;
        let mut next = |n: u32| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            x % n
        };
        let mut joined: Vec<Binding> = Vec::new();
        for step in 0..2000 {
            if next(8) == 0 || joined.is_empty() {
                let account = ["alice", "bob", "carol", "dave"][next(4) as usize];
                joined.push(join(&reg, account, &[next(5) as u8; 32], &[1; 32]));
            }
            let at = &joined[next(joined.len() as u32) as usize];
            match reg.post(at, b(next(200_000) as usize, 0)) {
                Ok(_) | Err(ChannelError::Unauthorized) => {}
                Err(e) => panic!("step {step}: {e:?}"),
            }
            let inner = reg.inner.lock_recover();
            let mut total = 0;
            let mut channels = 0;
            for (name, acc) in &inner.accounts {
                assert!(!acc.channels.is_empty(), "step {step}: {name} without a channel");
                let of = |s: &ChannelSlot| s.ring.entries.iter().map(cost).sum::<u64>();
                assert!(acc.channels.values().all(|s| s.ring.bytes == of(s)), "step {step}");
                let bytes: u64 = acc.channels.values().map(of).sum();
                assert_eq!(acc.bytes, bytes, "step {step}");
                let by: BTreeSet<_> =
                    acc.channels.iter().filter(|(_, s)| s.ring.bytes > 0).map(|(id, s)| (s.ring.bytes, *id)).collect();
                assert_eq!(acc.by_bytes.0, by, "step {step}");
                assert!(inner.by_channels.0.contains(&(acc.channels.len() as u64, name.clone())), "step {step}");
                assert!(acc.channels.iter().all(|(id, s)| inner.by_use[&s.last_used] == (name.clone(), *id)));
                assert!(bytes <= MIB && acc.channels.len() <= 3, "step {step}");
                total += bytes;
                channels += acc.channels.len();
            }
            assert_eq!((inner.total_bytes, inner.by_use.len()), (total, channels), "step {step}");
            assert_eq!(inner.by_channels.0.len(), inner.accounts.len(), "step {step}");
            assert!(total <= 2 * MIB && channels <= 7, "step {step}");
        }
    }

    /// The account's reader permits are shared by all its channels.
    #[test]
    fn reader_permits_are_per_account() {
        let reg = ChannelRegistry::new(RingConfig {
            readers_per_account: 2,
            ..RingConfig::default()
        })
        .unwrap();
        let a1 = join(&reg, "alice", &[1; 32], &[1; 32]);
        let a2 = join(&reg, "alice", &[2; 32], &[2; 32]);
        let bob = join(&reg, "bob", &[1; 32], &[3; 32]);
        let (_, r1) = reg.open(&a1).unwrap();
        let (_, r2) = reg.open(&a2).unwrap();
        let p1 = r1.clone().try_acquire_owned().unwrap();
        let _p2 = r2.clone().try_acquire_owned().unwrap();
        assert!(r1.clone().try_acquire_owned().is_err());
        let (_, rb) = reg.open(&bob).unwrap();
        assert!(rb.try_acquire_owned().is_ok());
        drop(p1);
        assert!(r1.try_acquire_owned().is_ok());
    }

    #[test]
    fn ring_query_parsing() {
        assert_eq!(parse_ring_query(Some("from=5")), Some((5, 0, None)));
        assert_eq!(parse_ring_query(Some("from=5&wait=10")), Some((5, 10, None)));
        assert_eq!(parse_ring_query(Some("wait=99&from=1")), Some((1, 30, None)));
        assert_eq!(parse_ring_query(Some("from=1&calls=7")), Some((1, 0, Some(7))));
        assert_eq!(parse_ring_query(Some("from=1&calls=x")), None);
        assert_eq!(
            parse_ring_query(Some(&format!("from={}", u64::MAX))),
            Some((u64::MAX, 0, None))
        );
        assert_eq!(parse_ring_query(Some("wait=3")), None);
        assert_eq!(parse_ring_query(None), None);
        assert_eq!(parse_ring_query(Some("from=x")), None);
        assert_eq!(parse_ring_query(Some("from=1&wait=-1")), None);
        assert_eq!(parse_ring_query(Some("from")), None);
    }

    #[test]
    fn hex_ids() {
        assert_eq!(parse_hex::<2>("0aFF"), Some([0x0a, 0xff]));
        assert_eq!(parse_hex::<2>("0a"), None);
        assert_eq!(parse_hex::<2>("0aff00"), None);
        assert_eq!(parse_hex::<2>("zzzz"), None);
        let rid = [0xAB; 16];
        assert_eq!(parse_hex::<16>(&hex::encode(rid)), Some(rid));
    }
}
