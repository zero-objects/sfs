//! Scan-Recovery: disaster-recovery scan over raw container blocks (D-22).
//!
//! # Overview
//!
//! [`scan_recover`] walks every [`BASE_BLOCK`]-aligned offset in the
//! container's data region `[2*BASE_BLOCK, file_len)`.  At each block start
//! it looks for the framed unit-record layout:
//!
//! ```text
//! [block start]  reclen : u32 LE
//!                <encoded UnitRecord — starts with a record magic>
//! ```
//!
//! A record magic at offset `+4` within a block indicates a unit record:
//! [`crate::unit::RECORD_MAGIC`] (v14) or the magic of the layout before v14
//! ([`crate::alt::record::has_magic`]; such a record is kept on disk as it is).
//! In a GCM container the frame is sealed and recognised by opening it.
//! `EVICT_MAGIC` at offset `+0` indicates an evicted block (counted only).
//!
//! # Head selection
//!
//! For each UUID the scan may find multiple records.  The **head** = the one
//! written last ([`UnitRecord::written`]); of records before v14 the one no
//! other same-UUID record names (`choose_head`).
//!
//! # Catalog reconstruction
//!
//! 1. **IdCatalog** is rebuilt from the scanned heads: `uuid → head_addr`.
//! 2. **KeyCatalog**: the paths of the on-disk `KeyCatalog` when it reads
//!    completely (backup-node fallback already baked in by the trie layer).
//!    Otherwise from the names in the heads (`names_of_heads`): a v14 record
//!    carries the names of its unit.  A unit without them (a record before
//!    v14), or below a directory that is gone, is linked under
//!    `.sfs/lost+found/<uuid-hex>`.
//!
//! # A container that cannot be repaired
//!
//! [`salvage`] copies what reads into a new container and leaves the old one
//! as it is.
//!
//! # Atomicity
//!
//! The rebuilt catalogs are published via `ContainerHeader::commit` (the same
//! atomic double-buffer protocol used by normal writes), so the container
//! opens normally afterward with `Engine::open`.
//!
//! # Reliance on existing safety layers
//!
//! - `ContainerHeader::load` already picks the valid higher-seq slot for
//!   single-slot corruption — we only need best-effort defaults when BOTH
//!   slots fail.
//! - `UnitRecord::decode` is bounded and never panics on garbage.
//! - Catalog `get`/`scan_prefix` fall back to the backup trie node silently.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;

use crate::catalog::trie::{IdCatalog, KeyCatalog, Uuid};
use crate::container::alloc::Allocator;
use crate::container::backend::{Backend, BASE_BLOCK};
use crate::container::header::{BlockAddr, CatalogRoots, ContainerHeader};
use crate::crypto::{derive_meta_key, AeadAes256Gcm, CIPHER_AES256_GCM, CIPHER_NONE};
use crate::unit::{UnitRecord, Written};
use crate::version::store::alt_suites;
use crate::version::store::Engine;
use crate::{Error, Result};

pub use crate::version::store::salvage::{salvage, SalvageLoss, SalvageReport};

// ── RecoverReport ─────────────────────────────────────────────────────────────

/// Summary of what [`scan_recover`] found and repaired.
#[derive(Debug, Default)]
pub struct RecoverReport {
    /// Total [`BASE_BLOCK`]-aligned offsets scanned in the data region.
    pub scanned_blocks: u64,

    /// Number of valid `UnitRecord`s (magic + CRC) found during the scan.
    pub units_found: u64,

    /// Number of distinct UUIDs whose head was identified and used to rebuild
    /// the `IdCatalog`.
    pub uuid_heads_rebuilt: u64,

    /// Number of units that got their paths from the names in their records,
    /// because the key catalog did not read.
    pub units_named_by_record: u64,

    /// Number of units re-linked under `.sfs/lost+found/<uuid-hex>` because
    /// neither the key catalog nor their record gives a path.
    /// Commit units (no path since rc.3) reachable from HEAD are not counted:
    /// they are unlinked again (`commit_units_kept`).
    pub units_relinked_lostfound: u64,

    /// Number of commit units (no path) reachable from HEAD whose
    /// `.sfs/lost+found/` link was removed after the rebuild; they stay
    /// readable through their commitish.
    pub commit_units_kept: u64,

    /// Number of commits reachable from HEAD that could not be loaded after the
    /// rebuild (the walk does not continue past them); their units, if found,
    /// stay linked under `.sfs/lost+found/`.
    pub commits_unreadable: u64,

    /// Error of the pass that removes the `.sfs/lost+found/` links of commit
    /// units and lists the names two units have, if it failed (the rebuild
    /// itself succeeded).
    pub commit_pass_error: Option<String>,

    /// Why the HEAD of a container before v14 in `.sfs/COMMIT_HEAD` was not
    /// moved into the rebuilt header (the unit is not 16 bytes, does not
    /// decrypt, its signature or the Writer-Set does not verify); `None`
    /// when it moved or there was none.  Path and `commit_head` stay as they
    /// were; the catalogs are published all the same.
    pub commit_head_error: Option<String>,

    /// Number of evicted-block headers (`EVICT_MAGIC`) found during the scan.
    /// These are counted only; they represent superseded versions and are not
    /// linked into the rebuilt catalog.
    pub evicted_blocks_found: u64,

    /// `true` if `ContainerHeader::load` failed for BOTH header slots and we
    /// proceeded with a best-effort default header (`commit_seq = 0`, empty
    /// catalog roots).
    pub header_recovered_from_backup: bool,

    /// `true` if the `IdCatalog` was rebuilt from the block scan (as opposed
    /// to the on-disk catalog being intact and no rebuild being necessary).
    pub catalog_rebuilt: bool,

    /// Number of heads taken from the still readable `IdCatalog` of the
    /// header instead of being chosen from the scan.  0 when the id
    /// catalog was damaged: every head was then chosen from the scan.
    pub heads_from_id_catalog: u64,
}

// ── scan_recover ──────────────────────────────────────────────────────────────

/// Scan the container at `path` for recoverable unit records and rebuild the
/// catalogs if damage is detected.
///
/// # When to call
///
/// Call this when `Engine::open` fails (e.g. both catalog roots corrupt) or
/// when you suspect catalog damage.  After `scan_recover` returns `Ok`, the
/// container at `path` can be opened normally with `Engine::open`.
///
/// # Errors
///
/// Among others, and with nothing written: the integrity key is lost, the
/// Writer-Set is lost, or the header of a signed container is.  Then
/// [`salvage`] makes a copy.
///
/// # Signature
///
/// Takes `&Path` rather than `&mut Engine` so it can be called even when the
/// engine cannot be opened at all.  Internally it opens its own `Backend` +
/// `ContainerHeader`, performs the scan, rebuilds the catalogs, and commits
/// the new header atomically.
///
/// # Algorithm
///
/// 1. Open `Backend`; load `ContainerHeader` via `ContainerHeader::load`
///    (which already handles single-slot corruption).  If both slots fail, use
///    a best-effort default and record it in `report.header_recovered_from_backup`.
/// 2. Walk `[2*BASE_BLOCK, file_len)` at `BASE_BLOCK` steps.  At each block
///    start check `bytes[+4..+12]` for a record magic (unit record) or
///    `bytes[+0..+8] == EVICT_MAGIC` (evicted block).  For unit-record hits,
///    read the `reclen` prefix and call `UnitRecord::decode` (safe, no-panic).
/// 3. Group records by UUID.  When the header's `IdCatalog` still reads, it
///    names the published head of every unit: those heads are taken, and
///    records of units it does not name (removed units, units of a session
///    that crashed before its header flip) are left out.  Otherwise the
///    **head** = the record written last ([`UnitRecord::written`]) for a
///    header commit that took place.  Records before v14 carry no number:
///    of those the one no same-UUID record refers to (`parent`,
///    `concurrent_strains`, `superseded`) with the most changes, then the
///    longest parent chain; highest-addr tiebreak.
/// 4. Rebuild `IdCatalog` (uuid → head_addr) from the heads.
/// 5. Rebuild `KeyCatalog`: carry over the paths of the old catalog; when it
///    did not read completely, take the names from the heads, and link units
///    without one under `.sfs/lost+found/<uuid-hex>`.  A removed unit stays
///    removed.
/// 6. `flush()` then `ContainerHeader::commit` — one atomic publish.
///
/// # Key parameter
///
/// `root_key` must be the same key that was used to create the container.
/// Pass [`crate::version::store::PHASE1_KEY`] for containers created with the
/// keyless constructors, or the per-container key for keyed containers.
pub fn scan_recover(path: &Path, root_key: [u8; 32]) -> Result<RecoverReport> {
    let mut backend = Backend::open(path)?;
    let Rebuilt { mut report, units, contested } = rebuild_catalogs(&mut backend, root_key, false)?;
    drop(backend);
    if units {
        let settled =
            Engine::open_with_key(path, root_key).and_then(|mut eng| settle_rebuilt(&mut eng, &contested, &mut report));
        if let Err(e) = settled {
            report.commit_pass_error = Some(e.to_string());
        }
    }
    Ok(report)
}

/// The container at `path` as far as it reads, for a copy: every change
/// stays in RAM.  Its catalogs are rebuilt as [`scan_recover`] does when they,
/// the header, the key ring or a head do not read; the report says what was
/// found then.
///
/// Unlike [`scan_recover`] it takes a container whose integrity key is lost:
/// reading does not need it.
pub(crate) fn open_for_copy(path: &Path, root_key: [u8; 32]) -> Result<(Engine, Option<RecoverReport>)> {
    if let Ok(eng) = Engine::from_backend(Backend::open_scratch(path)?, root_key) {
        if eng.catalogs_and_heads_read() {
            return Ok((eng, None));
        }
    }
    let mut backend = Backend::open_scratch(path)?;
    let Rebuilt { mut report, units, contested } = rebuild_catalogs(&mut backend, root_key, true)?;
    if !units {
        return Err(Error::Integrity(
            "no unit record opens: the key is not that of the container, or nothing of it is left".into(),
        ));
    }
    let mut eng = Engine::from_backend(backend, root_key)?;
    if let Err(e) = settle_rebuilt(&mut eng, &contested, &mut report) {
        report.commit_pass_error = Some(e.to_string());
    }
    Ok((eng, Some(report)))
}

/// The way out where recovery changes nothing.
const COPY_IT: &str = "copy its content to a new container (`sfs salvage`)";

/// What [`rebuild_catalogs`] did.
struct Rebuilt {
    report: RecoverReport,
    /// Whether any unit was found.
    units: bool,
    /// Units with a name another unit got in the rebuilt catalog.
    contested: Vec<Uuid>,
}

/// Steps 1 to 6 of [`scan_recover`] on `backend`.  `for_copy`: the backend is
/// a scratch one that is only read afterwards ([`open_for_copy`]).
fn rebuild_catalogs(backend: &mut Backend, root_key: [u8; 32], for_copy: bool) -> Result<Rebuilt> {
    let mut report = RecoverReport::default();

    // ── 1. Load header ─────────────────────────────────────────────────────
    let header = match ContainerHeader::load(backend, Some(&root_key)) {
        Ok(h) => h,
        Err(_) => {
            // A header that is there is not written over: with a wrong key
            // the container would lose its last commit.
            if for_copy {
                ContainerHeader::clear_slots(backend)?;
            } else {
                ContainerHeader::check_lost(backend)?;
            }
            report.header_recovered_from_backup = true;
            default_header()
        }
    };

    // Without its Writer-Set a container reads nothing; the copy takes the
    // records unchecked then, and says so.
    let header = match crate::version::store::recovery_writer_set(backend, &header, &root_key) {
        Ok(_) => header,
        Err(_) if for_copy => {
            ContainerHeader { sign_mode: crate::container::header::SignMode::Unsigned, writer_set: None, ..header }
        }
        Err(e) => {
            return Err(Error::Integrity(format!("scan recovery: the Writer-Set does not read ({e}); {COPY_IT}")));
        }
    };

    // ── 2. Block scan ──────────────────────────────────────────────────────
    let data_start: u64 = 2 * BASE_BLOCK as u64;
    let file_len = backend.len();
    let cipher = header.cipher;

    // uuid → Vec<(block_addr, UnitRecord)>: all valid records found.
    let mut all_records: HashMap<Uuid, Vec<(BlockAddr, UnitRecord)>> = HashMap::new();
    let mut evicted_count: u64 = 0;
    let mut scanned: u64 = 0;

    // When both header slots were lost we try both strategies (GCM and
    // plaintext).  Track which cipher the evidence actually points to so
    // we can write the correct cipher back into the recovered header.
    // `None` = not yet determined; `Some(id)` = first positively matched id.
    let mut detected_cipher: Option<crate::crypto::CipherSuiteId> = None;

    let mut off = data_start;
    while off + BASE_BLOCK as u64 <= file_len {
        scanned += 1;

        // Dual-strategy scan: when the cipher is known (from a readable header)
        // use the appropriate single strategy.  When both header slots were lost
        // and we defaulted to GCM, try BOTH strategies so that a CIPHER_NONE
        // container is recoverable even without a header.
        //
        // Strategy (a): GCM — attempt `open_with_nonce`; AAD binding rejects
        //               relocated/replayed blocks.
        // Strategy (b): plaintext — check a record magic at offset +4 (v14 or
        //               the layout before; [`is_record_magic`]) and decode
        //               directly (pre-D5-0.2 CIPHER_NONE layout).
        //
        // Accept whichever strategy yields a valid `UnitRecord` first.
        let found_rec = if cipher == CIPHER_AES256_GCM && !report.header_recovered_from_backup {
            // Known-GCM container (header was readable): GCM-only path.
            try_read_unit_record_gcm_at(backend, off, file_len, &root_key)
        } else if cipher != CIPHER_AES256_GCM && !report.header_recovered_from_backup {
            // Known non-GCM container (e.g. CIPHER_NONE, header was readable):
            // plaintext magic-sniff path.
            if off + 12 <= file_len {
                let mut magic_buf = [0u8; 8];
                if backend.read_at(off + 4, &mut magic_buf).is_ok()
                    && is_record_magic(&magic_buf)
                {
                    try_read_unit_record_at(backend, off, file_len, cipher)
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            // Both header slots lost — cipher unknown.  Try GCM first (the
            // common/default case), then fall back to plaintext (CIPHER_NONE).
            // This restores cipher-agnostic recovery without needing a header.
            // Also record which strategy succeeded so we can set the correct
            // cipher in the recovered header.
            let gcm_result = try_read_unit_record_gcm_at(backend, off, file_len, &root_key);
            if gcm_result.is_some() {
                if detected_cipher.is_none() {
                    detected_cipher = Some(CIPHER_AES256_GCM);
                }
                gcm_result
            } else if off + 12 <= file_len {
                let mut magic_buf = [0u8; 8];
                if backend.read_at(off + 4, &mut magic_buf).is_ok()
                    && is_record_magic(&magic_buf)
                {
                    let pt_result = try_read_unit_record_at(backend, off, file_len, CIPHER_NONE);
                    if pt_result.is_some() && detected_cipher.is_none() {
                        detected_cipher = Some(CIPHER_NONE);
                    }
                    pt_result
                } else {
                    None
                }
            } else {
                None
            }
        };

        if let Some(rec) = found_rec {
            report.units_found += 1;
            all_records
                .entry(rec.uuid)
                .or_default()
                .push((off, rec));
            off += BASE_BLOCK as u64;
            continue;
        }

        // Check for EVICT_MAGIC at offset +0 (evicted blocks are not framed
        // with a length prefix — the magic is the very first byte).
        if off + 8 <= file_len {
            let mut magic_buf = [0u8; 8];
            if backend.read_at(off, &mut magic_buf).is_ok() && crate::version::store::is_evict_magic(&magic_buf) {
                evicted_count += 1;
            }
        }

        off += BASE_BLOCK as u64;
    }

    report.scanned_blocks = scanned;
    report.evicted_blocks_found = evicted_count;

    // ── 3. Head selection ──────────────────────────────────────────────────
    // When the header's id catalog still reads (only the key catalog is
    // damaged), it names the published head of every unit and is taken as it
    // is.  The scan also finds records that were never published — a write
    // or transaction that crashed before its header flip leaves its record
    // as an unreferenced child of the published head — and the records of
    // removed units; choosing from the scan resurrected both (the
    // never-published record of a rolled-back in-place write no longer read).
    let published: Option<HashMap<Uuid, BlockAddr>> =
        if report.header_recovered_from_backup || header.roots.id_root == 0 {
            None
        } else {
            IdCatalog::open(header.roots.id_root, header.cipher, &root_key)
                .scan_all(backend)
                .ok()
                .map(|v| v.into_iter().collect())
        };
    // A record of a later commit is of one that did not take place.
    let last_commit = if report.header_recovered_from_backup { u64::MAX } else { header.commit_seq };
    let integrity = match crate::version::store::load_key_ring(backend, &header, &root_key) {
        Ok(crate::crypto::key_ring::Ring::V3(ring)) => Some(ring.integrity),
        _ => None,
    };
    let backend_ref: &Backend = backend;
    let undone = |rec: &UnitRecord, older: &UnitRecord| {
        integrity.is_some_and(|k| crate::version::store::write_undone(backend_ref, &header, &k, &root_key, rec, older))
    };
    let mut heads: HashMap<Uuid, (BlockAddr, UnitRecord)> = HashMap::new();

    for (uuid, records) in &all_records {
        if let Some(published) = &published {
            let Some(&addr) = published.get(uuid) else {
                continue;
            };
            if let Some((_, rec)) = records.iter().find(|(a, _)| *a == addr) {
                heads.insert(*uuid, (addr, rec.clone()));
                report.heads_from_id_catalog += 1;
                continue;
            }
            // The named record did not scan (damaged): choose from the scan.
        }
        if let Some((addr, rec)) = choose_head(records, last_commit, &undone) {
            heads.insert(*uuid, (*addr, rec.clone()));
        }
    }

    report.uuid_heads_rebuilt = heads.len() as u64;

    // When both header slots were lost, the cipher was inferred from the scan.
    // Update the header's cipher field so the recovered header is consistent
    // with the actual on-disk records (avoids GCM-opening plaintext records
    // after an Engine::open on a CIPHER_NONE container).
    let header = if report.header_recovered_from_backup {
        if let Some(found_cipher) = detected_cipher {
            // Content cipher: recovered from the suite of a head record's first
            // content fragment (records name the suite of every
            // fragment).  The header names the suite new fragments are written
            // under ([`crate::crypto::write_suite`]): a fragment of any GCM suite
            // gives suite 4 (a suite-1 fragment is from a container that is not
            // lifted yet, whose header names 1 and writes 4 all the same), XTS
            // and NONE give themselves.  In v10 the metadata cipher is
            // ALWAYS GCM while `content_cipher` may be NONE / XTS / GCM
            // (Security-Fix #5), so it must NOT be assumed equal to the metadata
            // cipher.  Fall back to the detected metadata cipher only if no head
            // record has a content fragment.
            let content_cipher = heads
                .values()
                .find_map(|(_, rec)| {
                    rec.streams[crate::unit::StreamKind::Content as usize]
                        .as_ref()
                        .and_then(|sm| sm.frags.first())
                        .map(|f| f.suite)
                })
                .map(crate::crypto::write_suite)
                .unwrap_or_else(|| crate::crypto::write_suite(found_cipher));
            ContainerHeader {
                cipher: found_cipher,
                content_cipher,
                ..header
            }
        } else {
            header
        }
    } else {
        header
    };

    if heads.is_empty() {
        // No unit record found: an empty catalog is all the scan can rebuild.
        // Publish it when the header was lost or a catalog root no longer
        // reads (the header kept pointing at the destroyed nodes,
        // recovery reported Ok and every later write failed on them).  An
        // undamaged empty container is left as it is.
        let crypto = crate::catalog::trie::NodeCrypto::new(header.cipher, &root_key);
        let unreadable = |root: BlockAddr| {
            root != 0
                && crate::catalog::trie::Trie::for_each_node_block(backend, root, &crypto, &mut |_| {})
                    .is_err()
        };
        let damaged = unreadable(header.roots.key_root) || unreadable(header.roots.id_root);
        // Without a header nothing says that the key is right.  A container
        // without units still has its catalogs; when they do not open either,
        // an empty header would hide what is there from the right key.
        if report.header_recovered_from_backup
            && !(data_start..file_len).step_by(BASE_BLOCK as usize).any(|at| {
                [CIPHER_AES256_GCM, CIPHER_NONE].into_iter().any(|cipher| {
                    let crypto = crate::catalog::trie::NodeCrypto::new(cipher, &root_key);
                    crate::catalog::trie::is_node(backend, at, &crypto)
                })
            })
        {
            return Err(Error::Integrity(
                "the header is lost, and no unit record or catalog opens: the key is not that of the container, \
                 or nothing of it is left"
                    .into(),
            ));
        }
        report.catalog_rebuilt = damaged;
        if report.header_recovered_from_backup || damaged {
            // Empty catalogs with real root nodes (open reads root 0 as an
            // address).  A failed publish is propagated: recovery that cannot
            // write them did NOT succeed and must not report Ok.
            let (header, ring) = rebuilt_key_ring(backend, header, &heads, &report, &root_key, for_copy)?;
            let header = settle_lost_header(backend, header, &heads, &report)?;
            rebuild_and_publish(backend, &header, &heads, &mut report, &root_key, ring, for_copy)?;
        }
        return Ok(Rebuilt { report, units: false, contested: Vec::new() });
    }

    report.catalog_rebuilt = true;

    // ── 4 + 5 + 6. Rebuild catalogs and publish ────────────────────────────
    // The rebuilt header is v14 and names a key ring of version 3: settled
    // before the first write, so a container without integrity key is left
    // as it is (the error names the remedy).  So is a signed one without its
    // header: the owner's key was in it, and the header recovery writes is
    // unsigned, which would let everybody with the root key write.
    if !for_copy && report.header_recovered_from_backup && heads.values().any(|(_, rec)| rec.signature().is_some()) {
        return Err(Error::Integrity(format!(
            "scan recovery: the header is lost and the records are signed; whose signatures count was in the \
             header; {COPY_IT}"
        )));
    }
    let (header, ring) = rebuilt_key_ring(backend, header, &heads, &report, &root_key, for_copy)?;
    let header = settle_lost_header(backend, header, &heads, &report)?;
    let contested = rebuild_and_publish(backend, &header, &heads, &mut report, &root_key, ring, for_copy)?;
    Ok(Rebuilt { report, units: true, contested })
}

/// Step 7 of [`scan_recover`] on an engine over the rebuilt container (one or
/// two more header commits): names two units have, and commit units.
fn settle_rebuilt(eng: &mut Engine, contested: &[Uuid], report: &mut RecoverReport) -> Result<()> {
    if !contested.is_empty() {
        eng.settle_contested_names(contested)?;
    }
    keep_commit_units(eng, report)
}

/// Commit units have no path, so step 5 linked every surviving one
/// under `.sfs/lost+found/<hex>`.  Walk the commits reachable from the heads and
/// remove those links again; the id-catalog entries stay, so each commit stays
/// readable through its commitish.
fn keep_commit_units(eng: &mut Engine, report: &mut RecoverReport) -> Result<()> {
    let mut stack = eng.commit_heads()?;
    let mut seen: HashSet<Uuid> = HashSet::new();
    let mut links: Vec<String> = Vec::new();
    while let Some(id) = stack.pop() {
        if !seen.insert(id) {
            continue;
        }
        match eng.commit_record(id) {
            Ok(record) => stack.extend(record.commit.parents.iter().copied()),
            Err(_) => {
                report.commits_unreadable += 1;
                continue;
            }
        }
        let hex: String = id.iter().map(|b| format!("{b:02x}")).collect();
        let link = format!(".sfs/lost+found/{hex}");
        if eng.uuid_for_path(&link).ok() == Some(id) {
            links.push(link);
        }
    }
    if links.is_empty() {
        return Ok(());
    }
    eng.transaction(|e| {
        for link in &links {
            // Only the link: a commit unit has no names.
            e.unlink_pathless(link)?;
        }
        Ok(())
    })?;
    report.commit_units_kept = links.len() as u64;
    report.units_relinked_lostfound = report.units_relinked_lostfound.saturating_sub(links.len() as u64);
    Ok(())
}

// ── Internal helpers ──────────────────────────────────────────────────────────

/// The key ring of the rebuilt v14 header, settled before the first write,
/// and the header with the key epoch that goes with it.  `None` keeps the
/// ring of a v14 header.
///
/// For a loaded header [`crate::version::store::recovery_key_ring`].  When the
/// header is lost in both slots, or the ring it names does not read, a ring of
/// version 3 whose integrity key is derived from `root_key` and checked
/// against the recovered heads
/// ([`crate::version::store::lost_header_key_ring`]); that is the right key
/// only for the root key of key epoch 0.
///
/// `for_copy`: where all that ends in an error, a ring with a key that fits
/// nothing.  The copy is only read, and reading takes the root key alone; the
/// signatures cover the container id that comes from the lost key, so the copy
/// takes the records unchecked then.
fn rebuilt_key_ring(
    backend: &Backend,
    header: ContainerHeader,
    heads: &HashMap<Uuid, (BlockAddr, UnitRecord)>,
    report: &RecoverReport,
    root_key: &[u8; 32],
    for_copy: bool,
) -> Result<(ContainerHeader, Option<crate::crypto::key_ring::KeyRing>)> {
    use crate::version::store::{load_key_ring, lost_header_key_ring, recovery_key_ring, sealed_epoch};
    let records = || heads.values().map(|(_, rec)| rec);
    // A lost header says nothing of the key epoch; the blocks open at theirs.
    let key_epoch = if report.header_recovered_from_backup {
        sealed_epoch(backend, records(), root_key).unwrap_or(0)
    } else {
        header.key_epoch
    };
    let header = ContainerHeader { key_epoch, ..header };
    let lost = report.header_recovered_from_backup || load_key_ring(backend, &header, root_key).is_err();
    let ring = if !lost {
        recovery_key_ring(backend, &header, root_key)
    } else if key_epoch > 0 {
        Err(Error::Integrity(format!(
            "scan recovery: the key ring is lost and the content is sealed at key epoch {key_epoch}; the \
             integrity key comes from the root key of key epoch 0, which recovery does not have; {}",
            crate::crypto::key_ring::NEED_NEW_CONTAINER
        )))
    } else {
        inplace_undo_images(backend, crate::version::store::alt_suites(header.cipher)).and_then(|images| {
            let undo_image = |uuid: &Uuid, frag: u32, version: u64| images.get(&(*uuid, frag, version)).cloned();
            lost_header_key_ring(backend, header.cipher, records(), root_key, &undo_image).map(Some)
        })
    };
    match ring {
        Ok(ring) => Ok((header, ring)),
        Err(_) if for_copy => {
            let none = crate::crypto::integrity::derive_integrity_key(root_key);
            let header =
                ContainerHeader { sign_mode: crate::container::header::SignMode::Unsigned, writer_set: None, ..header };
            Ok((header, Some(crate::crypto::key_ring::KeyRing::new(none))))
        }
        Err(e) => Err(e),
    }
}

/// The sealed bytes of the in-place undo images in the eviction tail, by
/// `(uuid, frag, old_version)`: what [`settle_undo_images`] writes back into
/// the live slots, read here without writing ([`rebuilt_key_ring`] checks the
/// integrity key against a fragment whose live slot holds an uncommitted
/// overwrite).
fn inplace_undo_images(backend: &Backend, alt: crate::unit::AltSuites) -> Result<HashMap<(Uuid, u32, u64), Vec<u8>>> {
    use crate::version::store::EvictedBlock;
    let scanned = crate::retention::scan_eviction_tail(backend, 2 * BASE_BLOCK as u64, backend.len(), alt)?;
    let mut images = HashMap::new();
    for b in scanned.iter().filter(|b| b.inplace_addr != 0) {
        let mut buf = vec![0u8; b.encoded_len as usize];
        backend.read_at(b.loc_addr, &mut buf)?;
        let ev = EvictedBlock::decode(&buf, b.length as usize, alt)?;
        images.insert((b.uuid, b.frag, b.old_version), ev.bytes);
    }
    Ok(images)
}

/// Both header slots lost: the default header starts at `commit_seq` 0,
/// below the `target_commit_seq` of every in-place undo image in the tail,
/// and the next open applied them all as uncommitted overwrites (the
/// live slots went back to old versions and failed GCM authentication).
/// Settle them here against the recovered heads and continue the sequence
/// above every image and every record.  A loaded header is returned as it is.
fn settle_lost_header(
    backend: &mut Backend,
    header: ContainerHeader,
    heads: &HashMap<Uuid, (BlockAddr, UnitRecord)>,
    report: &RecoverReport,
) -> crate::Result<ContainerHeader> {
    if !report.header_recovered_from_backup {
        return Ok(header);
    }
    let last_undo = settle_undo_images(backend, heads, crate::version::store::alt_suites(header.cipher))?;
    // Records written from now on come after those there are.
    let last_record = heads.values().map(|(_, rec)| rec.written.commit).max().unwrap_or(0);
    Ok(ContainerHeader { commit_seq: last_undo.max(last_record), ..header })
}

/// Rebuild IdCatalog + KeyCatalog from `heads` and publish atomically.
///
/// `ring` is the key ring of the rebuilt v14 header ([`rebuilt_key_ring`]):
/// `None` keeps the one `header` names, `Some` is stored with the catalogs.
/// A HEAD kept in the unit `.sfs/COMMIT_HEAD` (commits before rc.3) goes
/// into the header and the path is dropped, in the same header commit
/// ([`crate::version::store::take_commit_head_unit`], as the lift does).
///
/// `for_copy`: the eviction tail stays where it is, above it come the new
/// catalogs; nothing is allocated in that container any more.
///
/// Returns the units with a name another one got.
fn rebuild_and_publish(
    backend: &mut Backend,
    header: &ContainerHeader,
    heads: &HashMap<Uuid, (BlockAddr, UnitRecord)>,
    report: &mut RecoverReport,
    root_key: &[u8; 32],
    ring: Option<crate::crypto::key_ring::KeyRing>,
    for_copy: bool,
) -> crate::Result<Vec<Uuid>> {
    // IMPORTANT: set the allocator frontier to the current END OF FILE.
    //
    // We MUST NOT overwrite any existing on-disk data (unit records, data
    // blocks, old catalog nodes) while building the new catalogs.  The safest
    // boundary is the current file length — all new catalog allocations will
    // go at EOF, growing the container.  This avoids the class of bug where
    // a naively-computed `max_end` (from unit record addresses only) falls
    // below the existing catalog trie nodes, causing new allocations to
    // overwrite them BEFORE we have finished reading them.
    let mut alloc = Allocator::new(backend);
    // The block at the top of the file — the eviction tail and, in WAL mode,
    // the WAL region above it — must stay at the top: the allocator and
    // `rebuild_allocator` treat everything below `tail_low` as forward space,
    // and the tail scan only reads `[tail_low, wal_start or EOF)`.  The new
    // catalogs go past the current end of file, so that block is moved above
    // them afterwards (`relocate_top_block`), as `Allocator::grow_for` does
    // when the forward region grows.
    let old_len = backend.len();
    let mut forward_end: u64 = 2 * BASE_BLOCK as u64;
    {
        // Also try to push past any reachable old catalog nodes so that the
        // `set_forward_frontier` call accounts for the existing catalog.
        let mut max_end: u64 = backend.len();

        // Incorporate the old key_root trie nodes if readable.
        let trie_crypto = crate::catalog::trie::NodeCrypto::new(header.cipher, root_key);
        if header.roots.key_root != 0 {
            let _ = crate::catalog::trie::Trie::for_each_node_block(
                backend,
                header.roots.key_root,
                &trie_crypto,
                &mut |addr| {
                    max_end = max_end.max(addr + 2 * BASE_BLOCK as u64);
                    forward_end = forward_end.max(addr + 2 * BASE_BLOCK as u64);
                },
            );
        }
        // Incorporate the old id_root trie nodes if readable (may fail if corrupt).
        if header.roots.id_root != 0 {
            let _ = crate::catalog::trie::Trie::for_each_node_block(
                backend,
                header.roots.id_root,
                &trie_crypto,
                &mut |addr| {
                    max_end = max_end.max(addr + 2 * BASE_BLOCK as u64);
                    forward_end = forward_end.max(addr + 2 * BASE_BLOCK as u64);
                },
            );
        }

        // Also push past all known unit records and their fragment locations.
        for (addr, rec) in heads.values() {
            // The frame as stored (its length prefix): a record before v14
            // keeps its old layout on disk.
            let raw_size = crate::version::store::unit_record_raw_size(backend, *addr, header.cipher)?;
            let frame_end = addr + round_up_block(raw_size);
            max_end = max_end.max(frame_end);
            forward_end = forward_end.max(frame_end);
            for sm in rec.streams.iter().flatten() {
                for loc in sm.frags.iter().map(|f| &f.loc) {
                    if loc.addr != 0 {
                        let loc_end = loc.addr + round_up_block(loc.len as u64);
                        max_end = max_end.max(loc_end);
                        forward_end = forward_end.max(loc_end);
                    }
                }
            }
        }

        // Grow the backend if max_end is beyond current file length (defensive).
        if max_end > backend.len() {
            backend.grow(max_end)?;
        }

        alloc.set_forward_frontier(max_end);
    }

    // 4. Build IdCatalog: uuid → head_addr.
    let mut new_id_catalog = IdCatalog::create(backend, &mut alloc, header.cipher, root_key)?;
    for (uuid, (addr, _)) in heads {
        new_id_catalog.put_uuid(backend, &mut alloc, uuid, *addr)?;
    }

    // 5. Build KeyCatalog: carry over surviving paths, link remainder to
    // lost+found.
    let mut new_key_catalog = KeyCatalog::create(backend, &mut alloc, header.cipher, root_key)?;
    let mut uuid_has_path: HashSet<Uuid> = HashSet::new();
    // The old key catalog read completely: a unit without a path had none
    // before the damage either (removed — `remove` only unlinks, D-13 — or a
    // commit unit) and is not linked under lost+found (removed files
    // came back there when only the id catalog was damaged).
    let mut key_catalog_complete = false;

    if header.roots.key_root != 0 {
        let old_key_cat = KeyCatalog::open(header.roots.key_root, header.cipher, root_key);
        // scan_paths already uses backup-node fallback internally.
        if let Ok(surviving) = old_key_cat.scan_paths(backend, &[]) {
            key_catalog_complete = true;
            for (path_bytes, uuid) in surviving {
                if heads.contains_key(&uuid)
                    && new_key_catalog
                        .put_path(backend, &mut alloc, &path_bytes, &uuid)
                        .is_ok()
                {
                    uuid_has_path.insert(uuid);
                }
            }
        }
    }

    let mut contested = Vec::new();
    if !key_catalog_complete {
        let named = names_of_heads(heads);
        for (path, uuid) in &named.paths {
            new_key_catalog.put_path(backend, &mut alloc, path, uuid)?;
            uuid_has_path.insert(*uuid);
        }
        report.units_named_by_record = named.units;
        contested = named.contested;
        for uuid in heads.keys().filter(|u| !uuid_has_path.contains(*u)) {
            new_key_catalog.put_path(backend, &mut alloc, &lost_found_key(uuid), uuid)?;
            report.units_relinked_lostfound += 1;
        }
    }

    // HEAD of commits before rc.3: for a header before v14 with an
    // empty `commit_head`, from `.sfs/COMMIT_HEAD` of the rebuilt key catalog
    // into the header, the path dropped from it; both go with the header
    // commit below.  The head record is read with the header's signature
    // check (in WriterSet mode with the loaded set).  When that fails
    // (length, decryption, signature, Writer-Set), path and `commit_head`
    // stay as they are, the reason goes into the report, and the catalogs
    // are published all the same: a failed HEAD move must not stop the
    // recovery (each attempt grows the file).
    let mut commit_head = header.commit_head;
    let before_v14 = header.format_version < crate::container::header::FORMAT_VERSION;
    if before_v14
        && commit_head == [0u8; 16]
        && new_key_catalog.get_path(backend, crate::version::store::COMMIT_HEAD_KEY.as_bytes())?.is_some()
    {
        let moved = crate::version::store::recovery_writer_set(backend, header, root_key).and_then(|writer_set| {
            crate::version::store::take_commit_head_unit(
                backend,
                &mut alloc,
                &mut new_key_catalog,
                &new_id_catalog,
                header,
                root_key,
                writer_set.as_ref(),
            )
        });
        match moved {
            Ok(Some(head)) => commit_head = head,
            Ok(None) => {}
            Err(e) => report.commit_head_error = Some(e.to_string()),
        }
    }

    // The key ring (v14): a new one of version 3 goes with the catalogs,
    // below the top block moved next.
    let key_ring = match &ring {
        Some(ring) => crate::version::store::store_key_ring(backend, &mut alloc, ring, root_key, header.key_epoch)?,
        None => header.key_ring,
    };

    // 6. Move the eviction tail (and WAL) above the new catalogs, then publish.
    let top = if for_copy {
        TopBlock { tail_low: header.tail_low, wal_region_offset: header.wal_region_offset }
    } else {
        relocate_top_block(backend, header, old_len, forward_end, alloc.live_hwm())?
    };
    let header = ContainerHeader {
        tail_low: top.tail_low,
        wal_region_offset: top.wal_region_offset,
        key_ring,
        commit_head,
        // The catalogs, the key ring and everything before them lie below.
        frontier: alloc.forward_frontier(),
        ..header.clone()
    };
    publish_rebuilt_catalogs(
        backend,
        &header,
        new_key_catalog.root(),
        new_id_catalog.root(),
        root_key,
    )?;
    Ok(contested)
}

/// The key a unit without a path gets.
fn lost_found_key(uuid: &Uuid) -> Vec<u8> {
    let hex: String = uuid.iter().map(|b| format!("{b:02x}")).collect();
    format!(".sfs/lost+found/{hex}").into_bytes()
}

/// The catalog keys the heads give ([`names_of_heads`]).
struct RecordNames {
    paths: BTreeMap<Vec<u8>, Uuid>,
    /// Units with at least one path in `paths`, removed units not counted.
    units: u64,
    /// Units with a name another one has as well and got.
    contested: Vec<Uuid>,
}

/// The paths of the units by the names in their records (v14): the name and
/// the directory it is in, up to the root.  A removed unit gets the key that
/// keeps its removal for the sync.  A unit without names (a record before
/// v14, a commit) and a name in a directory that is removed or gone give
/// none.
///
/// Two units can have the same name: replicas that created it both, of which
/// one is an open conflict, or a forgotten unit whose old record still lies in
/// a free block.  The unit written last gets the path; the others are for
/// [`Engine::settle_contested_names`].
fn names_of_heads(heads: &HashMap<Uuid, (BlockAddr, UnitRecord)>) -> RecordNames {
    use crate::unit::{FLAT_PARENT, ROOT_PARENT};
    // The path of each directory asked for, `None`: it has none.
    let mut known: HashMap<Uuid, Option<Vec<u8>>> = HashMap::from([(ROOT_PARENT, Some(Vec::new()))]);
    let mut dir_path = |dir: &Uuid| -> Option<Vec<u8>> {
        let mut up: Vec<(Uuid, &[u8])> = Vec::new();
        let mut cur = *dir;
        let mut path = loop {
            if let Some(path) = known.get(&cur) {
                break path.clone();
            }
            // Until its path is known a directory has none: a cycle ends here.
            known.insert(cur, None);
            match heads.get(&cur).map(|(_, rec)| &rec.binding) {
                None => break None,
                // Not v14: it is linked under lost+found.
                Some(None) => {
                    known.insert(cur, Some(lost_found_key(&cur)));
                }
                Some(Some(b)) => match b.names.first() {
                    None => break None,
                    Some(e) if e.parent == FLAT_PARENT => {
                        known.insert(cur, Some(e.name.clone()));
                    }
                    Some(e) => {
                        up.push((cur, &e.name));
                        cur = e.parent;
                    }
                },
            }
        };
        for (dir, name) in up.into_iter().rev() {
            if let Some(path) = &mut path {
                path.push(b'/');
                path.extend_from_slice(name);
            }
            known.insert(dir, path.clone());
        }
        path
    };

    let mut last_first: Vec<(&Uuid, &UnitRecord)> = heads.iter().map(|(uuid, (_, rec))| (uuid, rec)).collect();
    last_first.sort_by_key(|(uuid, rec)| (std::cmp::Reverse(rec.written), **uuid));
    let mut out = RecordNames { paths: BTreeMap::new(), units: 0, contested: Vec::new() };
    for (uuid, rec) in last_first {
        let Some(binding) = &rec.binding else { continue };
        if binding.is_removed() {
            out.paths.insert(crate::version::store::removed_key(uuid).into_bytes(), *uuid);
            continue;
        }
        let (mut placed, mut taken) = (false, false);
        for e in &binding.names {
            let path = if e.parent == FLAT_PARENT {
                e.name.clone()
            } else {
                let Some(mut path) = dir_path(&e.parent) else { continue };
                path.push(b'/');
                path.extend_from_slice(&e.name);
                path
            };
            if *out.paths.entry(path).or_insert(*uuid) == *uuid {
                placed = true;
            } else {
                taken = true;
            }
        }
        out.units += u64::from(placed);
        if taken {
            out.contested.push(*uuid);
        }
    }
    out
}

/// Where [`relocate_top_block`] put the top of the file.
struct TopBlock {
    tail_low: u64,
    wal_region_offset: u64,
}

/// Move the top block of the file — the eviction tail `[tail_low, wal_start)`
/// and, in WAL mode, the WAL region `[wal_start, old_len)` — above the catalogs
/// that recovery wrote past `old_len`, keeping it flush at the new end of file.
///
/// Every forward block (catalog node, record, fragment, also those of a
/// session that crashed before its header flip) lies below the lowest real
/// tail block: the allocator never lets the forward region pass `tail_low` and
/// moves the tail up before it would.  The block therefore starts at the
/// lowest evicted block at or above `forward_end` (the end of the old catalogs
/// and the elected heads), else at the WAL start, else at `old_len` (empty).
/// Evicted-block copies below `forward_end` are stale (left by an earlier
/// relocation) and stay where they are.
///
/// The bytes are copied, not moved: the old range stays as it is (forward
/// garbage below the new `tail_low`), so a crash before the header flip leaves
/// the container as it was and recovery can run again.
fn relocate_top_block(
    backend: &mut Backend,
    header: &ContainerHeader,
    old_len: u64,
    forward_end: u64,
    catalogs_end: u64,
) -> crate::Result<TopBlock> {
    let wal_start = header.wal_region_offset;
    let wal_start = (wal_start != 0 && wal_start >= forward_end && wal_start <= old_len).then_some(wal_start);
    let tail_end = wal_start.unwrap_or(old_len);
    let scan_from = round_up_block(forward_end).min(tail_end);
    let scanned = crate::retention::scan_eviction_tail(backend, scan_from, tail_end, crate::version::store::alt_suites(header.cipher))?;
    // With a usable `header.tail_low` the block starts there or at the
    // gap-free downward extension a crashed session built below it (the tail
    // allocator grows downward without gaps).  Other valid-looking tail
    // blocks below it are stale copies a WAL-mode move left in place.  When
    // a catalog is damaged, `forward_end` can lie far below them; taking the
    // lowest of them copied most of the file on every recovery (the
    // container doubled per `scan_recover`).
    let hinted = header.tail_low;
    let top_lo = if hinted >= scan_from && hinted <= tail_end && hinted.is_multiple_of(BASE_BLOCK as u64) {
        let mut below: Vec<(u64, u64)> = scanned
            .iter()
            .filter(|b| b.loc_addr < hinted)
            .map(|b| (b.loc_addr, b.loc_addr + round_up_block(b.encoded_len as u64).max(BASE_BLOCK as u64)))
            .collect();
        below.sort_by_key(|&(a, _)| std::cmp::Reverse(a));
        let mut low = hinted;
        for (a, end) in below {
            if end == low {
                low = a;
            } else if end < low {
                break;
            }
        }
        low
    } else {
        scanned.iter().map(|b| b.loc_addr).min().unwrap_or(tail_end)
    };
    let top_len = old_len - top_lo;
    let new_lo = round_up_block(catalogs_end.max(backend.len().saturating_sub(top_len)));
    let new_len = new_lo + top_len;
    if new_len > backend.len() {
        backend.grow(new_len)?;
    }
    if top_len > 0 {
        let mut buf = vec![0u8; top_len as usize];
        backend.read_at(top_lo, &mut buf)?;
        backend.write_at(new_lo, &buf)?;
    }
    Ok(TopBlock {
        tail_low: new_lo,
        wal_region_offset: wal_start.map_or(0, |w| new_lo + (w - top_lo)),
    })
}

/// Undo images in the tail after both header slots were lost.
///
/// An in-place overwrite (D-17) copies the old block to the tail with
/// `inplace_addr` and the `target_commit_seq` of its publish; an open applies
/// the images whose target lies above the header's `commit_seq`.  The
/// header that named the committed sequence is gone, so the image is
/// judged by the recovered head instead: a head that still names the
/// overwritten version at that slot did not get the overwrite, and the slot
/// is restored now.  Returns the highest `target_commit_seq` found (`0`
/// without tail blocks); the rebuilt header continues above it, so the next
/// open applies none of them again.
fn settle_undo_images(
    backend: &mut Backend,
    heads: &HashMap<Uuid, (BlockAddr, UnitRecord)>,
    alt: crate::unit::AltSuites,
) -> Result<u64> {
    use crate::unit::StreamKind;
    use crate::version::store::EvictedBlock;
    let data_start = 2 * BASE_BLOCK as u64;
    let scanned = crate::retention::scan_eviction_tail(backend, data_start, backend.len(), alt)?;
    let mut max_target = 0u64;
    let mut restored = false;
    for b in &scanned {
        // What names no unit is the content of a file that holds a container.
        let Some((_, rec)) = heads.get(&b.uuid) else { continue };
        max_target = max_target.max(b.target_commit_seq);
        if b.inplace_addr == 0 {
            continue;
        }
        let Some(sm) = &rec.streams[StreamKind::Content as usize] else { continue };
        let f = b.frag as usize;
        let names_old = sm
            .frags
            .get(f)
            .is_some_and(|e| e.version == b.old_version && e.loc.addr == b.inplace_addr);
        if !names_old {
            continue;
        }
        let mut buf = vec![0u8; b.encoded_len as usize];
        backend.read_at(b.loc_addr, &mut buf)?;
        let ev = EvictedBlock::decode(&buf, b.length as usize, alt)?;
        let mut slot = vec![0u8; round_up_block(ev.bytes.len() as u64) as usize];
        slot[..ev.bytes.len()].copy_from_slice(&ev.bytes);
        backend.write_at(b.inplace_addr, &slot)?;
        restored = true;
    }
    if restored {
        backend.flush()?;
    }
    Ok(max_target)
}

/// One flush + `ContainerHeader::commit` to make rebuilt roots durable.
///
/// The header written is v14 (format consolidation): `old_header` carries
/// the recorded frontier and the key ring of the rebuild
/// ([`rebuild_and_publish`]); the content suite is the write suite
/// ([`crate::crypto::write_suite`]: 1 → 4); the change set is not tracked.
/// `commit_head` is that of `old_header`: [`rebuild_and_publish`] took a
/// HEAD kept in `.sfs/COMMIT_HEAD` into it, or left it empty
/// ([`RecoverReport::commit_head_error`]).
///
/// If both header slots are currently invalid (e.g. both were zeroed during
/// the disaster that triggered recovery), bootstraps a baseline header into
/// slot 0 first so that `ContainerHeader::commit` can proceed.  The baseline
/// is the v14 header with empty roots and the `commit_seq` of
/// [`settle_lost_header`]; `commit` then writes `next`
/// (one above) into slot 1, restoring a valid double-buffer state.
fn publish_rebuilt_catalogs(
    backend: &mut Backend,
    old_header: &ContainerHeader,
    key_root: BlockAddr,
    id_root: BlockAddr,
    root_key: &[u8; 32],
) -> crate::Result<()> {
    let v14 = ContainerHeader {
        format_version: crate::container::header::FORMAT_VERSION,
        content_cipher: crate::crypto::write_suite(old_header.content_cipher),
        // The catalogs are rebuilt from a scan, so the change set of the old
        // header is not valid: the next commit scans.
        changes_root: crate::container::header::CHANGES_UNKNOWN,
        ..old_header.clone()
    };
    // Bootstrap slot 0 if both slots are lost, so commit can find an active slot.
    let slot0_ok = ContainerHeader::load(backend, Some(root_key)).is_ok();
    if !slot0_ok {
        // Both slots invalid — write a minimal baseline into slot 0.
        let baseline = ContainerHeader {
            roots: CatalogRoots { key_root: 0, id_root: 0 },
            ..v14.clone()
        };
        baseline.write_slot0(backend, Some(root_key))?;
        backend.flush()?;
    }

    backend.flush()?;
    let next = ContainerHeader {
        roots: CatalogRoots { key_root, id_root },
        commit_seq: old_header.commit_seq + 1,
        ..v14
    };
    ContainerHeader::commit(backend, &next, Some(root_key))
}

/// Whether the 8 bytes after a frame's length prefix are the magic of a
/// unit record: v14 ([`crate::unit::RECORD_MAGIC`]) or the layout before
/// ([`crate::alt::record::has_magic`]).
fn is_record_magic(magic: &[u8; 8]) -> bool {
    *magic == crate::unit::RECORD_MAGIC || crate::alt::record::has_magic(magic)
}

/// Try to read and decode a length-prefixed `UnitRecord` at `frame_addr`.
///
/// On-disk layout at `frame_addr`:
/// ```text
/// reclen : u32 LE  (4 bytes)
/// <UnitRecord encoded body — starts with a record magic>  (reclen bytes)
/// ```
///
/// `header_cipher` is the container's metadata suite: it gives the suites a
/// record before v14 does not name ([`alt_suites`]).
///
/// Returns `Some(UnitRecord)` on success, `None` on any parse or CRC error.
/// Never panics on garbage data.
fn try_read_unit_record_at(
    b: &Backend,
    frame_addr: BlockAddr,
    file_len: u64,
    header_cipher: crate::crypto::CipherSuiteId,
) -> Option<UnitRecord> {
    if frame_addr + 4 > file_len {
        return None;
    }
    let mut len_buf = [0u8; 4];
    b.read_at(frame_addr, &mut len_buf).ok()?;
    let reclen = u32::from_le_bytes(len_buf) as usize;

    // Minimum encoded UnitRecord is 30 bytes.
    if reclen < 30 {
        return None;
    }
    // Sanity bound: unit records carry only metadata (fragment location vectors,
    // version vectors, stream descriptors) — raw fragment data lives in separate
    // data blocks.  16 MiB is already far beyond any realistic record body size.
    if reclen > 16 * 1024 * 1024 {
        return None;
    }
    let body_end = frame_addr + 4 + reclen as u64;
    if body_end > file_len {
        return None;
    }

    let mut buf = vec![0u8; reclen];
    b.read_at(frame_addr + 4, &mut buf).ok()?;
    UnitRecord::decode(&buf, alt_suites(header_cipher)).ok()
}

/// Try to read and decode a GCM-encrypted `UnitRecord` at `frame_addr`.
///
/// On-disk layout (v3 GCM):
/// ```text
/// reclen : u32 LE  (4 bytes)   ← ct+tag length
/// nonce  : [u8; 12]            (12 bytes)
/// ct+tag : [u8; reclen]        (authenticated ciphertext)
/// ```
///
/// Returns `Some(UnitRecord)` if decryption and decode succeed, `None` on any
/// error.  Never panics on garbage data (all errors are returned as `None`).
fn try_read_unit_record_gcm_at(
    b: &Backend,
    frame_addr: BlockAddr,
    file_len: u64,
    key: &[u8; 32],
) -> Option<UnitRecord> {
    // Need at least: reclen(4) + nonce(12) + tag(16) = 32 bytes minimum.
    if frame_addr + 32 > file_len {
        return None;
    }
    let mut len_buf = [0u8; 4];
    b.read_at(frame_addr, &mut len_buf).ok()?;
    let reclen = u32::from_le_bytes(len_buf) as usize;

    // ct+tag must be at least 16 bytes (GCM tag) and not absurdly large.
    if reclen < 16 {
        return None;
    }
    if reclen > 16 * 1024 * 1024 + 16 {
        return None;
    }

    let body_end = frame_addr + 4 + 12 + reclen as u64;
    if body_end > file_len {
        return None;
    }

    let mut nonce = [0u8; 12];
    b.read_at(frame_addr + 4, &mut nonce).ok()?;

    let mut ct = vec![0u8; reclen];
    b.read_at(frame_addr + 16, &mut ct).ok()?;

    // Build AAD: addr(8 LE) || kind_marker(0x01)
    let mut aad = [0u8; 9];
    aad[..8].copy_from_slice(&frame_addr.to_le_bytes());
    aad[8] = 0x01u8;

    let meta_key = derive_meta_key(key);
    let encoded = AeadAes256Gcm::open_with_nonce(&meta_key, &nonce, &aad, &ct).ok()?;
    UnitRecord::decode(&encoded, alt_suites(CIPHER_AES256_GCM)).ok()
}

/// Round `n` up to the next multiple of [`BASE_BLOCK`] (minimum one block).
fn round_up_block(n: u64) -> u64 {
    let b = BASE_BLOCK as u64;
    if n == 0 {
        return b;
    }
    (n + b - 1) & !(b - 1)
}

/// Build a minimal placeholder `ContainerHeader` when both on-disk header
/// slots are unreadable.  Uses sane defaults so the subsequent scan and
/// catalog rebuild can proceed.
///
/// # Cipher limitation (both-slots-lost case)
///
/// The cipher suite used when the container was originally created is encoded
/// in the header.  When **both** header slots are corrupt, the cipher is not
/// recoverable from raw block data alone — there is no per-block field that
/// redundantly stores it.  This function therefore defaults to
/// [`CIPHER_AES256_GCM`] for the metadata and to its write suite
/// ([`crate::crypto::write_suite`], suite 4) for the content.
///
/// **Inherent limitation**: if the original container used a different cipher
/// (e.g. ChaCha20-Poly1305), fragment decryption will fail for every block
/// recovered after this path is taken.  The unit records (metadata) will be
/// correctly rebuilt in the catalog, but `read_at` / `checkout` will return
/// decryption errors.  There is no workaround short of knowing the original
/// cipher out-of-band; this is an accepted limitation of the both-slots-lost
/// scenario.
///
/// # Key epoch and key ring
///
/// The header is v14 at key epoch 0 and names no key ring yet: the rebuild
/// writes one of version 3 whose integrity key is derived from the root key
/// recovery is given, taken as that of epoch 0
/// ([`crate::version::store::lost_header_key_ring`]).  A head record in the
/// v14 form written at a later epoch ends recovery with the remedy, a head
/// with a fragment MAC checks the derived key before anything is written;
/// with only heads before v14 the key is taken unchecked (a container
/// re-keyed before v14 gets an integrity key that is not its own).
fn default_header() -> ContainerHeader {
    use crate::container::header::{ContainerParams, SignMode, FORMAT_VERSION, MAGIC};
    use crate::crypto::{write_suite, CIPHER_AES256_GCM};

    ContainerHeader {
        magic: MAGIC,
        format_version: FORMAT_VERSION,
        cipher: CIPHER_AES256_GCM,
        // Both-slots-lost recovery cannot reliably infer the content cipher (it is
        // not stored in any record); default it to the GCM the engine writes in
        // this format (`write_suite`: suite 4).  If the content
        // had been re-ciphered, content reads will fail until the true content
        // cipher is supplied out-of-band — an accepted limitation of this scenario.
        content_cipher: write_suite(CIPHER_AES256_GCM),
        params: ContainerParams {
            max_fragsize_exp: 22,
            eviction_code: 0,
            base_block: BASE_BLOCK,
        },
        roots: CatalogRoots {
            key_root: 0,
            id_root: 0,
        },
        writer_set: None,
        commit_seq: 0,
        wal_applied_seq: 0,
        wal_region_offset: 0,
        pad_blocks: false,
        // Both-slots-lost recovery cannot infer signing state; default to Unsigned.
        sign_mode: SignMode::Unsigned,
        writer_pubkey: [0u8; 32],
        owner_pubkey: [0u8; 32],
        writer_set_epoch: 0,
        // Both-slots-lost recovery cannot infer the key epoch; default to 0.
        key_epoch: 0,
        // Recovery cannot infer the tail low watermark.  `0` is below any valid
        // frontier, so the v11 mount sanity-clamp treats it as an untrusted hint
        // and falls back to a full backward tail scan (fail-safe).  The next
        // normal `publish()` restamps the true `alloc.tail_low()`.
        tail_low: 0,
        // Both-slots-lost recovery cannot recover the Argon2id salt (it is not
        // stored redundantly).  A password-protected container recovered this way
        // is unopenable-by-password regardless; zero is the inert default.
        salt: [0u8; 16],
        // Not recorded / not tracked: the rebuild records the frontier and
        // writes a key ring of version 3 ([`rebuild_and_publish`],
        // [`rebuilt_key_ring`]); the next commit scans.
        frontier: 0,
        changes_root: crate::container::header::CHANGES_UNKNOWN,
        commit_head: [0u8; 16],
        key_ring: [0u8; 16],
    }
}

/// The head among the `records` of one unit the scan found: the one written
/// last ([`UnitRecord::written`]) for a header commit up to `last_commit`.
/// `None` when there is none: a unit of a commit that did not take place.
/// Of a write that was undone (`undone`, with the record before it) the
/// predecessor is the head.
///
/// The addresses in the records do not tell: `Engine::gc` and a replaced head
/// free blocks, and a head that a later write puts there is named by the
/// older record.
///
/// Before v14 a record carries no number, and nothing freed its block.
/// Candidates are the records no other one refers to as `parent`, in
/// `concurrent_strains` or in `superseded` (a commit pin and re-cipher
/// replaced the head by a sibling and listed it there).  Among them the head
/// is the one with the most changes, then the longest parent chain; the block
/// address only breaks ties.  Address order is not write order: the allocator
/// reuses freed blocks, so a later record can lie below an earlier one.
fn choose_head<'a>(
    records: &'a [(BlockAddr, UnitRecord)],
    last_commit: u64,
    undone: &dyn Fn(&UnitRecord, &UnitRecord) -> bool,
) -> Option<&'a (BlockAddr, UnitRecord)> {
    let mut last = records.iter().filter(|(_, r)| r.written.commit <= last_commit).max_by_key(|(_, r)| r.written)?;
    if last.1.written != Written::default() {
        // The predecessor is older, so this ends.
        while let Some(older) = records.iter().find(|(addr, r)| last.1.parent == Some(*addr) && r.written < last.1.written) {
            if !undone(&last.1, &older.1) {
                break;
            }
            last = older;
        }
        return Some(last);
    }
    let referenced: HashSet<BlockAddr> = records
        .iter()
        .flat_map(|(_, r)| {
            r.parent
                .into_iter()
                .chain(r.concurrent_strains.iter().copied())
                .chain(r.superseded.iter().copied())
        })
        .collect();
    let depth = chain_depths(records);
    let pick = |only_unreferenced: bool| {
        records
            .iter()
            .filter(|(_, r)| r.written == Written::default())
            .filter(|(addr, _)| !only_unreferenced || !referenced.contains(addr))
            .max_by_key(|(addr, rec)| (changes(rec), depth.get(addr).copied().unwrap_or(0), *addr))
    };
    // Fallback: every record is referenced (a cycle in corrupt data).
    pick(true).or_else(|| pick(false))
}

/// The sum of the counters of a record's version vectors: every change of the
/// unit raises it.
fn changes(rec: &UnitRecord) -> u128 {
    let streams = rec.streams.iter().flatten().map(|sm| sm.vv.sum());
    streams.chain(rec.binding.iter().map(|b| b.vv.sum())).sum()
}

/// Length of the parent chain of every record of one uuid, counted over the
/// records the scan found (a parent outside them ends the chain).  Iterative
/// with a step bound, so a cycle in corrupt data cannot loop.
fn chain_depths(records: &[(BlockAddr, UnitRecord)]) -> HashMap<BlockAddr, u64> {
    let parent: HashMap<BlockAddr, Option<BlockAddr>> =
        records.iter().map(|(a, r)| (*a, r.parent)).collect();
    let mut depth: HashMap<BlockAddr, u64> = HashMap::new();
    for (start, _) in records {
        if depth.contains_key(start) {
            continue;
        }
        // Walk up to a record whose depth is known or whose parent is unknown.
        let mut path = vec![*start];
        let mut base = 0u64;
        let mut cur = *start;
        while path.len() <= records.len() {
            match parent.get(&cur).copied().flatten() {
                Some(p) if parent.contains_key(&p) => {
                    if let Some(&d) = depth.get(&p) {
                        base = d + 1;
                        break;
                    }
                    path.push(p);
                    cur = p;
                }
                _ => break,
            }
        }
        for (i, addr) in path.iter().rev().enumerate() {
            depth.entry(*addr).or_insert(base + i as u64);
        }
    }
    depth
}

// ── Unit tests ────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::unit::{Signed, StreamMeta};
    use crate::version::vector::VersionVector;

    fn make_uuid(seed: u8) -> Uuid {
        [seed; 16]
    }

    fn empty_stream() -> StreamMeta {
        StreamMeta {
            frags: vec![],
            vv: VersionVector::new(),
            fragsize_exp: 12,
            last_frag_length: 0,
            pins: vec![],
        }
    }

    fn make_record(uuid: Uuid, parent: Option<BlockAddr>) -> UnitRecord {
        UnitRecord {
            uuid,
            streams: [Some(empty_stream()), None],
            parent,
            concurrent_strains: Vec::new(),
            db: None,
            superseded: Vec::new(),
            written: Written::default(),
            entries_changed: None,
            binding: None,
            signed: Signed::V14 { write_epoch: 0, signature: None },
        }
    }

    /// `bytes` as a length-prefixed plaintext frame at offset 0 of a fresh
    /// backend in `dir`.
    fn framed(dir: &tempfile::TempDir, bytes: &[u8]) -> Backend {
        let mut buf = vec![0u8; 2 * BASE_BLOCK as usize];
        buf[0..4].copy_from_slice(&(bytes.len() as u32).to_le_bytes());
        buf[4..4 + bytes.len()].copy_from_slice(bytes);
        let mut backend = Backend::create(&dir.path().join("test.sfs"), buf.len() as u64).unwrap();
        backend.write_at(0, &buf).unwrap();
        backend
    }

    // ── Unit: magic scan finds UnitRecord blocks ───────────────────────────

    #[test]
    fn try_read_unit_record_finds_valid_record() {
        let rec = make_record(make_uuid(1), None);
        let encoded = rec.encode();
        let reclen = encoded.len() as u32;
        let mut buf = vec![0u8; 2 * BASE_BLOCK as usize];
        buf[0..4].copy_from_slice(&reclen.to_le_bytes());
        buf[4..4 + encoded.len()].copy_from_slice(&encoded);

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.sfs");
        let mut backend = Backend::create(&path, buf.len() as u64).unwrap();
        backend.write_at(0, &buf).unwrap();

        let file_len = backend.len();
        let result = try_read_unit_record_at(&backend, 0, file_len, CIPHER_NONE);
        assert!(result.is_some(), "should find the framed record");
        assert_eq!(result.unwrap().uuid, make_uuid(1));
    }

    #[test]
    fn try_read_unit_record_skips_garbage() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.sfs");
        let backend = Backend::create(&path, BASE_BLOCK as u64).unwrap();
        let file_len = backend.len();
        let result = try_read_unit_record_at(&backend, 0, file_len, CIPHER_NONE);
        assert!(result.is_none(), "zero block should return None");
    }

    #[test]
    fn try_read_unit_record_skips_bad_crc() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.sfs");
        // Write a plausible reclen + record magic but garbage body (no valid CRC).
        let mut buf = vec![0u8; BASE_BLOCK as usize];
        let fake_reclen: u32 = 50;
        buf[0..4].copy_from_slice(&fake_reclen.to_le_bytes());
        buf[4..12].copy_from_slice(&crate::unit::RECORD_MAGIC);
        // rest is zeroes → CRC mismatch inside UnitRecord::decode
        let mut backend = Backend::create(&path, buf.len() as u64).unwrap();
        backend.write_at(0, &buf).unwrap();
        let file_len = backend.len();
        let result = try_read_unit_record_at(&backend, 0, file_len, CIPHER_NONE);
        assert!(result.is_none(), "bad CRC must return None");
    }

    #[test]
    fn try_read_unit_record_skips_truncated() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.sfs");
        // reclen claims 1000 bytes but file has only 16.
        let mut buf = vec![0u8; 16];
        let reclen: u32 = 1000;
        buf[0..4].copy_from_slice(&reclen.to_le_bytes());
        let mut backend = Backend::create(&path, buf.len() as u64).unwrap();
        backend.write_at(0, &buf).unwrap();
        let file_len = backend.len();
        let result = try_read_unit_record_at(&backend, 0, file_len, CIPHER_NONE);
        assert!(result.is_none(), "truncated frame must return None");
    }

    // ── Unit: head selection ───────────────────────────────────────────────

    /// Before v14: the record no other one names, then the higher address.
    #[test]
    fn head_selection_without_numbers() {
        let uuid = make_uuid(0xAA);
        let chain = [(8192, make_record(uuid, None)), (4096, make_record(uuid, Some(8192)))];
        assert_eq!(choose_head(&chain, u64::MAX, &|_, _| false).unwrap().0, 4096, "not the parent of the other");
        let tie = [(8192, make_record(uuid, None)), (12288, make_record(uuid, None))];
        assert_eq!(choose_head(&tie, u64::MAX, &|_, _| false).unwrap().0, 12288, "highest addr wins on tie");
        let cycle = [(4096, make_record(uuid, Some(8192))), (8192, make_record(uuid, Some(4096)))];
        assert!(choose_head(&cycle, u64::MAX, &|_, _| false).is_some());
    }

    /// The record written last is the head, also when an older one names its
    /// address; one of a commit that did not take place is none.
    #[test]
    fn head_selection_takes_the_record_written_last() {
        let uuid = make_uuid(0xAB);
        let record = |commit, number, parent, superseded: &[BlockAddr]| UnitRecord {
            written: Written { commit, number },
            superseded: superseded.to_vec(),
            ..make_record(uuid, parent)
        };
        // The block at 8192 held a record that was freed.
        let records = [
            (4096, record(3, 1, None, &[8192])),
            (12288, record(2, 9, Some(16384), &[])),
            (8192, record(5, 2, Some(4096), &[])),
            (20480, record(5, 1, Some(4096), &[8192])),
            (24576, make_record(uuid, None)),
        ];
        assert_eq!(choose_head(&records, 5, &|_, _| false).unwrap().0, 8192);
        assert_eq!(choose_head(&records, 4, &|_, _| false).unwrap().0, 4096);
        assert_eq!(choose_head(&records[2..4], 4, &|_, _| false), None);
        // The last write was undone: the record before it.
        assert_eq!(choose_head(&records, 5, &|rec, _| rec.written.number == 2).unwrap().0, 4096);
    }

    // ── Unit: round_up_block ───────────────────────────────────────────────

    #[test]
    fn round_up_block_zero() {
        assert_eq!(round_up_block(0), BASE_BLOCK as u64);
    }

    #[test]
    fn round_up_block_exact_multiple() {
        assert_eq!(round_up_block(BASE_BLOCK as u64), BASE_BLOCK as u64);
        assert_eq!(round_up_block(2 * BASE_BLOCK as u64), 2 * BASE_BLOCK as u64);
    }

    #[test]
    fn round_up_block_partial() {
        assert_eq!(round_up_block(1), BASE_BLOCK as u64);
        assert_eq!(round_up_block(BASE_BLOCK as u64 + 1), 2 * BASE_BLOCK as u64);
    }

    // ── Unit: record magics are distinct from EVICT_MAGIC ─────────────────

    #[test]
    fn unit_magic_distinct_from_evict_magic() {
        let evict = crate::version::store::EVICT_MAGIC;
        assert_ne!(crate::unit::RECORD_MAGIC, evict);
        assert!(!is_record_magic(&evict), "neither record magic (v14, before v14)");
    }

    /// The scan reads a frame in the v14 layout and one in the layout before
    /// v14 (an Altrecord kept on disk), and takes the suites the old record
    /// does not name from the container's metadata suite (R16a).
    #[test]
    fn try_read_unit_record_reads_both_layouts() {
        use crate::alt::record::{AltRecord, AltStreamMeta};

        let dir = tempfile::tempdir().unwrap();
        let rec = make_record(make_uuid(3), Some(4096));
        let backend = framed(&dir, &rec.encode());
        let mut magic = [0u8; 8];
        backend.read_at(4, &mut magic).unwrap();
        assert!(is_record_magic(&magic), "v14 magic");
        let got = try_read_unit_record_at(&backend, 0, backend.len(), CIPHER_NONE).expect("v14 frame");
        assert_eq!(got, rec);

        let dir = tempfile::tempdir().unwrap();
        let old = AltRecord {
            uuid: make_uuid(5),
            streams: [
                Some(AltStreamMeta {
                    unit_map: vec![7],
                    locations: vec![crate::container::segment::BlockLoc { addr: 8192, len: 100 }],
                    vv: VersionVector::new(),
                    fragsize_exp: 12,
                    last_frag_length: 100,
                    pins: vec![],
                    macs: vec![],
                    frag_tags: vec![],
                }),
                None,
            ],
            parent: None,
            concurrent_strains: vec![],
            content_suite: None,
            frag_suites: vec![],
            signature: None,
            db: None,
            superseded: vec![],
            binding: None,
            ws_key_epoch: None,
        };
        let backend = framed(&dir, &crate::alt::record::encode(&old));
        let mut magic = [0u8; 8];
        backend.read_at(4, &mut magic).unwrap();
        assert!(is_record_magic(&magic), "magic before v14");
        let got = try_read_unit_record_at(&backend, 0, backend.len(), CIPHER_NONE).expect("old frame");
        assert_eq!(got.uuid, make_uuid(5));
        assert!(matches!(got.signed, Signed::Alt { .. }), "kept in the old form");
        let f = &got.streams[0].as_ref().unwrap().frags[0];
        assert_eq!((f.version, f.suite, f.tag.len()), (7, CIPHER_NONE, 0), "content suite = header cipher");
    }
}
