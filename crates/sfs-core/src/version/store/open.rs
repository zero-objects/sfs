//! Creating and opening containers.

use super::*;

/// Write a header into slot 0 directly (used only at container creation, when no
/// header exists yet for `commit` to read).
///
/// Delegates to [`ContainerHeader::write_slot0`] with the container `root_key`
/// so the bootstrap slot carries a valid v10 header MAC (Security-Fix #3) —
/// otherwise the keyed `commit` that publishes seq 1 would reject slot 0.
fn write_header_slot0(b: &mut Backend, h: &ContainerHeader, root_key: &[u8; 32]) -> Result<()> {
    h.write_slot0(b, Some(root_key))
}

impl Engine {
    /// Create a fresh container at `path`.
    ///
    /// Writes the slot-0 header (seq 0) so [`ContainerHeader::commit`] has a
    /// baseline, creates empty catalogs, and commits the catalog roots into the
    /// header (seq 1).
    pub fn create(path: &Path) -> Result<Self> {
        Self::create_with_key(path, PHASE1_KEY)
    }

    /// Create a fresh container at `path` using a caller-supplied root key.
    ///
    /// Identical to [`Engine::create`] except all AEAD operations (catalog nodes,
    /// unit records, content blocks) are keyed under `root_key` instead of the
    /// Phase-1 constant.
    pub fn create_with_key(path: &Path, root_key: [u8; 32]) -> Result<Self> {
        // Start with a modest container; the allocator grows it as needed.
        let backend = Backend::create(path, 64 * BASE_BLOCK as u64)?;
        Self::bootstrap_new_container(backend, root_key)
    }

    /// Create a fresh **in-RAM** container (no filesystem path), keyed under
    /// `root_key` (D-6).
    ///
    /// The bytes are laid out identically to a file-backed container created by
    /// [`create_with_key`](Engine::create_with_key); [`snapshot`](Engine::snapshot)
    /// extracts them and [`open_in_memory_with_key`](Engine::open_in_memory_with_key)
    /// re-opens them, so a RAM container round-trips byte-for-byte with a file one.
    /// Intended for embedded / FFI callers that want a container with no file.
    pub fn create_in_memory_with_key(root_key: [u8; 32]) -> Result<Self> {
        let backend = Backend::create_in_memory(64 * BASE_BLOCK as u64)?;
        Self::bootstrap_new_container(backend, root_key)
    }

    /// Create a fresh **growable** in-RAM container selecting the **content**
    /// cipher suite (`CIPHER_NONE` / `CIPHER_AES256_GCM` / `CIPHER_XTS_AES256`),
    /// keyed under `root_key`.
    ///
    /// The RAM analogue of [`create_with_cipher_and_key`](Engine::create_with_cipher_and_key):
    /// unlike [`create_fixed_in_memory_with_cipher_and_key`](Engine::create_fixed_in_memory_with_cipher_and_key)
    /// (fixed `no_grow` device), this bootstraps over a growable buffer so large
    /// units allocate freely.  Used by the WASM adapter's read tests to build a
    /// multi-fragment container under each content cipher, then round-trip it
    /// through [`snapshot`](Engine::snapshot) / [`open_in_memory_with_key`](Engine::open_in_memory_with_key).
    pub fn create_in_memory_with_cipher_and_key(
        cipher_id: crate::crypto::CipherSuiteId,
        root_key: [u8; 32],
    ) -> Result<Self> {
        use crate::crypto::{CIPHER_NONE, CIPHER_XTS_AES256};
        if cipher_id != CIPHER_NONE
            && cipher_id != CIPHER_AES256_GCM
            && cipher_id != CIPHER_XTS_AES256
        {
            return Err(Error::Integrity(format!(
                "create: unknown content cipher suite {cipher_id:#06x} (expected NONE, AES256-GCM or XTS-AES256)"
            )));
        }
        let backend = Backend::create_in_memory(64 * BASE_BLOCK as u64)?;
        Self::bootstrap_over_backend(backend, cipher_id, root_key, [0u8; 16])
    }

    /// Create a fresh growable in-RAM container under `cipher_id`/`root_key` and
    /// stamp the Argon2id `salt` into its header (v12, D8c).
    ///
    /// The in-RAM analogue of [`create_with_cipher_key_and_salt`](Engine::create_with_cipher_key_and_salt):
    /// identical to [`create_in_memory_with_cipher_and_key`](Engine::create_in_memory_with_cipher_and_key)
    /// but persists `salt` so a later [`peek_container_salt_bytes`](crate::peek_container_salt_bytes)
    /// finds it and a password re-derives the same `root_key`.  The WASM adapter's
    /// `createWithPassword` uses this to build a password container entirely in RAM.
    pub fn create_in_memory_with_cipher_key_and_salt(
        cipher_id: crate::crypto::CipherSuiteId,
        root_key: [u8; 32],
        salt: [u8; 16],
    ) -> Result<Self> {
        use crate::crypto::{CIPHER_NONE, CIPHER_XTS_AES256};
        if cipher_id != CIPHER_NONE
            && cipher_id != CIPHER_AES256_GCM
            && cipher_id != CIPHER_XTS_AES256
        {
            return Err(Error::Integrity(format!(
                "create: unknown content cipher suite {cipher_id:#06x} (expected NONE, AES256-GCM or XTS-AES256)"
            )));
        }
        let backend = Backend::create_in_memory(64 * BASE_BLOCK as u64)?;
        Self::bootstrap_over_backend(backend, cipher_id, root_key, salt)
    }

    /// Re-open an in-RAM container from the bytes produced by
    /// [`snapshot`](Engine::snapshot) (or read off disk), keyed under `root_key`.
    ///
    /// The in-RAM analogue of [`open_with_key`](Engine::open_with_key): it takes
    /// the bytes as the backing buffer and drives the identical open path
    /// (header load, allocator rebuild, WAL replay).
    pub fn open_in_memory_with_key(bytes: Vec<u8>, root_key: [u8; 32]) -> Result<Self> {
        let backend = Backend::open_in_memory(bytes)?;
        Self::finish_open(backend, root_key)
    }

    /// Return a full byte image of this container's backing store.
    ///
    /// For an in-RAM container this is the buffer; for a file container it is the
    /// file's bytes.  The image can be persisted to a file or handed to
    /// [`open_in_memory_with_key`](Engine::open_in_memory_with_key).
    pub fn snapshot(&self) -> Result<Vec<u8>> {
        self.backend.snapshot()
    }

    /// Bootstrap a freshly-created (zeroed) `backend` into a new keyed container:
    /// write header slot 0, create the two catalogs, and commit the roots.
    ///
    /// Shared by [`create_with_key`](Engine::create_with_key) (file) and
    /// [`create_in_memory_with_key`](Engine::create_in_memory_with_key) (RAM) so
    /// the two paths are byte-identical by construction.
    fn bootstrap_new_container(mut backend: Backend, root_key: [u8; 32]) -> Result<Self> {
        // The two catalogs and the key ring first: every v14 header names a
        // key ring and records the frontier, the bootstrap slot as well.
        let initial_len = backend.len();
        let mut alloc = Allocator::new(&backend);
        let key_catalog = KeyCatalog::create(&mut backend, &mut alloc, CIPHER_AES256_GCM, &root_key)?;
        let id_catalog = IdCatalog::create(&mut backend, &mut alloc, CIPHER_AES256_GCM, &root_key)?;
        let (key_ring, key_ring_field) = new_key_ring(&mut backend, &mut alloc, &root_key)?;

        // Bootstrap header slot 0 at seq 0 (no roots yet).
        let boot = ContainerHeader {
            magic: MAGIC,
            format_version: FORMAT_VERSION,
            cipher: CIPHER_AES256_GCM,
            // Content and metadata start under the same suite (decision C: content
            // is the agile one and can later be re-ciphered via `recipher`).
            // GCM as the content suite is stored as suite 4, nonce and tag in
            // the record.
            content_cipher: write_suite(CIPHER_AES256_GCM),
            params: ContainerParams {
                max_fragsize_exp: MAX_FRAGSIZE_EXP,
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
            sign_mode: crate::container::header::SignMode::Unsigned,
            writer_pubkey: [0u8; 32],
            owner_pubkey: [0u8; 32],
            writer_set_epoch: 0,
            key_epoch: 0,
            // mkfs stamps the empty-tail low watermark = EOF at creation (v11, D-17).
            tail_low: initial_len,
            // Argon2id salt (v12, D8c): stamped by the password-KDF create path;
            // raw-key / insecure containers leave it inert (all-zero).
            salt: [0u8; 16],
            frontier: alloc.forward_frontier(),
            changes_root: 0,
            commit_head: [0u8; 16],
            key_ring: key_ring_field,
        };
        write_header_slot0(&mut backend, &boot, &root_key)?;
        backend.flush()?;

        // Commit the roots (seq 1) → becomes the active header.
        let header = ContainerHeader {
            roots: CatalogRoots {
                key_root: key_catalog.root(),
                id_root: id_catalog.root(),
            },
            commit_seq: 1,
            // Stamp the live tail low watermark (catalog creation may have grown
            // the backend / tail).
            tail_low: alloc.tail_low(),
            // Forward frontier after the catalog roots and the key ring; empty change set.
            frontier: alloc.forward_frontier(),
            changes_root: 0,
            ..boot
        };
        ContainerHeader::commit(&mut backend, &header, Some(&root_key))?;

        Ok(Engine {
            backend,
            header,
            alloc,
            key_catalog,
            id_catalog,
            changes: crate::version::changes::ChangeSet::empty(),
            suppress_commit: false,
            unit_record_decode_count: AtomicU64::new(0),
            mount_head_decodes: AtomicU64::new(0),
            eviction_clock: Mutex::new(None),
            fragment_write_timestamps: HashMap::new(),
            content_dates: HashMap::new(),
            session_date: crate::retention::system_time_utc() - 1,
            inplace_undo_journaled: std::collections::HashSet::new(),
            dir_times: HashMap::new(),
            opened_seq: 0,
            gaps_found: false,
            drop_replaced: false,
            crash_after_tail_copy: false,
            crash_after_n_inplace: None,
            resolve_cache: Mutex::new(HashMap::new()),
            record_cache: Mutex::new(RecordCache::new(1024)),
            open_fragments: Mutex::default(),
            wal: None,
            wal_asked_for: false,
            wal_overlay: Mutex::new(HashMap::new()),
            pending_wal_applied_seq: None,
            local_alias: 0,
            binding_events: Vec::new(),
            pending_dir_removals: Vec::new(),
            conflicts: Mutex::new(None),
            commit_links: Mutex::new(HashMap::new()),
            commits_settled: None,
            root_key,
            signing_key: None,
            ranked_caps_override: None,
            writer_set: None,
            read_only: false,
            sealed: None,
            op_depth: 0,
            keep_cut: false,
            op_journal: Vec::new(),
            savepoints: 0,
            #[cfg(any(test, feature = "test-hooks"))]
            uuid_seed: None,
            key_ring: crate::crypto::key_ring::Ring::V3(key_ring),
            grant_integrity_key: None,
        })
    }

    /// Create a fresh container at `path` selecting the **content** cipher suite.
    ///
    /// Security-Fix #5 (v10): the argument selects only the CONTENT cipher
    /// (`header.content_cipher`).  The METADATA cipher role (`header.cipher`)
    /// is ALWAYS `CIPHER_AES256_GCM` so trie nodes, unit records and meta
    /// streams are unconditionally sealed+authenticated — there is no
    /// plaintext-metadata container any more.  A "NONE container" now means
    /// GCM metadata + NONE (plaintext) content; an "XTS container" means GCM
    /// metadata + XTS (confidentiality-only) content.
    ///
    /// # When to use
    ///
    /// Use this to pick a non-default CONTENT cipher.  `CIPHER_NONE` (id 0) —
    /// the identity/no-op content cipher (no content confidentiality) — isolates
    /// the pure crypto overhead from FUSE-layer overhead in `compare.sh`.
    /// `CIPHER_XTS_AES256` selects length-preserving, confidentiality-only
    /// content (see docs/security-format-fixes.md #5).
    pub fn create_with_cipher(path: &Path, cipher_id: crate::crypto::CipherSuiteId) -> Result<Self> {
        Self::create_with_cipher_and_key(path, cipher_id, PHASE1_KEY)
    }

    /// Create a fresh container at `path` selecting the **content** cipher suite
    /// and a caller-supplied root key.
    ///
    /// Identical to [`Engine::create_with_cipher`] except all AEAD operations
    /// are keyed under `root_key` instead of the Phase-1 constant.  As with that
    /// method, `cipher_id` selects only `content_cipher`; `header.cipher`
    /// (metadata) is pinned to GCM (Security-Fix #5).
    pub fn create_with_cipher_and_key(
        path: &Path,
        cipher_id: crate::crypto::CipherSuiteId,
        root_key: [u8; 32],
    ) -> Result<Self> {
        Self::create_with_cipher_key_and_salt(path, cipher_id, root_key, [0u8; 16])
    }

    /// Create a fresh container at `path`, additionally stamping the Argon2id
    /// password-KDF `salt` into the header (v12, D8c).
    ///
    /// This is [`Engine::create_with_cipher_and_key`] for the password-create
    /// path: the caller derived `root_key = Argon2id(password, salt)` and hands
    /// the salt in so the container is self-contained (no `.salt` sidecar).  The
    /// open path reads it back keylessly via [`crate::peek_container_salt`].
    /// Raw-key / test-key creators use the plain variant (salt stays all-zero).
    pub fn create_with_cipher_key_and_salt(
        path: &Path,
        cipher_id: crate::crypto::CipherSuiteId,
        root_key: [u8; 32],
        salt: [u8; 16],
    ) -> Result<Self> {
        use crate::crypto::{CIPHER_NONE, CIPHER_XTS_AES256};
        // `cipher_id` is the CONTENT cipher and is free: NONE, XTS or GCM.  The
        // metadata cipher is fixed to GCM below, so the old "XTS is content-only,
        // reject at create" guard is gone — XTS is now a first-class content
        // choice.  Reject only genuinely unknown ids up front (they would
        // otherwise fail lazily at the first write via `cipher_suite()`).
        if cipher_id != CIPHER_NONE
            && cipher_id != CIPHER_AES256_GCM
            && cipher_id != CIPHER_XTS_AES256
        {
            return Err(Error::Integrity(format!(
                "create: unknown content cipher suite {cipher_id:#06x} (expected NONE, AES256-GCM or XTS-AES256)"
            )));
        }
        let backend = Backend::create(path, 64 * BASE_BLOCK as u64)?;
        Self::bootstrap_over_backend(backend, cipher_id, root_key, salt)
    }

    /// Create a fresh in-RAM container over a **fixed (`no_grow`) device-like**
    /// backend of `len` bytes (test/measurement helper).
    ///
    /// Unlike [`Engine::create_with_cipher_and_key`] (which lays down a growable
    /// file that `grow`s on demand), this bootstraps over a pre-sized backend
    /// that returns `StorageFull` from `grow` — the in-memory analogue of a
    /// fixed partition.  Used by the write-amplification regression bench to
    /// measure the device-like (never-relocate) eviction-tail path.
    pub fn create_fixed_in_memory_with_cipher_and_key(
        len: u64,
        cipher_id: crate::crypto::CipherSuiteId,
        root_key: [u8; 32],
    ) -> Result<Self> {
        use crate::crypto::{CIPHER_NONE, CIPHER_XTS_AES256};
        if cipher_id != CIPHER_NONE
            && cipher_id != CIPHER_AES256_GCM
            && cipher_id != CIPHER_XTS_AES256
        {
            return Err(Error::Integrity(format!(
                "create: unknown content cipher suite {cipher_id:#06x} (expected NONE, AES256-GCM or XTS-AES256)"
            )));
        }
        let backend = Backend::create_in_memory_fixed(len)?;
        Self::bootstrap_over_backend(backend, cipher_id, root_key, [0u8; 16])
    }

    /// Lay down a fresh v11 header + catalogs over an already-created `backend`
    /// and return the ready `Engine`.  Shared by the growable-file and the
    /// fixed-device constructors so both produce a byte-identical fresh layout.
    fn bootstrap_over_backend(
        mut backend: Backend,
        cipher_id: crate::crypto::CipherSuiteId,
        root_key: [u8; 32],
        salt: [u8; 16],
    ) -> Result<Self> {
        // The two catalogs and the key ring first: every v14 header names a
        // key ring and records the frontier, the bootstrap slot as well.
        let initial_len = backend.len();
        let mut alloc = Allocator::new(&backend);
        // Catalogs are METADATA — always sealed under GCM (Security-Fix #5),
        // never under the (possibly NONE/XTS) content cipher.
        let key_catalog = KeyCatalog::create(&mut backend, &mut alloc, CIPHER_AES256_GCM, &root_key)?;
        let id_catalog = IdCatalog::create(&mut backend, &mut alloc, CIPHER_AES256_GCM, &root_key)?;
        let (key_ring, key_ring_field) = new_key_ring(&mut backend, &mut alloc, &root_key)?;

        let boot = ContainerHeader {
            magic: MAGIC,
            format_version: FORMAT_VERSION,
            // Security-Fix #5: metadata cipher is ALWAYS GCM in v10.  The chosen
            // suite drives CONTENT only; `recipher` may later change
            // `content_cipher` (re-sealing content) while `cipher` stays GCM.
            cipher: CIPHER_AES256_GCM,
            // GCM is stored as "tag in the record" (`write_suite`); `cipher`
            // above stays suite 1.
            content_cipher: write_suite(cipher_id),
            params: ContainerParams {
                max_fragsize_exp: MAX_FRAGSIZE_EXP,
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
            sign_mode: crate::container::header::SignMode::Unsigned,
            writer_pubkey: [0u8; 32],
            owner_pubkey: [0u8; 32],
            writer_set_epoch: 0,
            key_epoch: 0,
            // mkfs stamps the empty-tail low watermark = EOF at creation (v11, D-17).
            tail_low: initial_len,
            // Argon2id salt (v12, D8c): stamped by the password-KDF create path;
            // raw-key / insecure containers leave it inert (all-zero).
            salt,
            frontier: alloc.forward_frontier(),
            changes_root: 0,
            commit_head: [0u8; 16],
            key_ring: key_ring_field,
        };
        write_header_slot0(&mut backend, &boot, &root_key)?;
        backend.flush()?;

        let header = ContainerHeader {
            roots: CatalogRoots {
                key_root: key_catalog.root(),
                id_root: id_catalog.root(),
            },
            commit_seq: 1,
            // Stamp the live tail low watermark (catalog creation may have grown
            // the backend / tail).
            tail_low: alloc.tail_low(),
            // Forward frontier after the catalog roots and the key ring; empty change set.
            frontier: alloc.forward_frontier(),
            changes_root: 0,
            ..boot
        };
        ContainerHeader::commit(&mut backend, &header, Some(&root_key))?;

        Ok(Engine {
            backend,
            header,
            alloc,
            key_catalog,
            id_catalog,
            changes: crate::version::changes::ChangeSet::empty(),
            suppress_commit: false,
            unit_record_decode_count: AtomicU64::new(0),
            mount_head_decodes: AtomicU64::new(0),
            eviction_clock: Mutex::new(None),
            fragment_write_timestamps: HashMap::new(),
            content_dates: HashMap::new(),
            session_date: crate::retention::system_time_utc() - 1,
            inplace_undo_journaled: std::collections::HashSet::new(),
            dir_times: HashMap::new(),
            opened_seq: 0,
            gaps_found: false,
            drop_replaced: false,
            crash_after_tail_copy: false,
            crash_after_n_inplace: None,
            resolve_cache: Mutex::new(HashMap::new()),
            record_cache: Mutex::new(RecordCache::new(1024)),
            open_fragments: Mutex::default(),
            wal: None,
            wal_asked_for: false,
            wal_overlay: Mutex::new(HashMap::new()),
            pending_wal_applied_seq: None,
            local_alias: 0,
            binding_events: Vec::new(),
            pending_dir_removals: Vec::new(),
            conflicts: Mutex::new(None),
            commit_links: Mutex::new(HashMap::new()),
            commits_settled: None,
            root_key,
            signing_key: None,
            ranked_caps_override: None,
            writer_set: None,
            read_only: false,
            sealed: None,
            op_depth: 0,
            keep_cut: false,
            op_journal: Vec::new(),
            savepoints: 0,
            #[cfg(any(test, feature = "test-hooks"))]
            uuid_seed: None,
            key_ring: crate::crypto::key_ring::Ring::V3(key_ring),
            grant_integrity_key: None,
        })
    }

    /// Create a fresh **Signed** container at `path`.
    pub fn create_signed_with_key(
        path: &Path,
        root_key: [u8; 32],
        signing_seed: [u8; 32],
    ) -> Result<Self> {
        use crate::container::header::SignMode;
        let (pubkey, sk) = crate::crypto::sign::keypair_from_seed(&signing_seed);
        let mut engine = Self::create_with_key(path, root_key)?;
        let next = ContainerHeader {
            sign_mode: SignMode::Signed,
            writer_pubkey: pubkey,
            commit_seq: engine.header.commit_seq + 1,
            ..engine.header.clone()
        };
        let next = engine.prepare_header(next)?;
        ContainerHeader::commit(&mut engine.backend, &next, Some(&engine.root_key))?;
        engine.header = next;
        engine.signing_key = Some(sk);
        Ok(engine)
    }

    /// Create a fresh Signed container with a specific cipher suite.
    pub fn create_signed_with_key_and_cipher(
        path: &Path,
        root_key: [u8; 32],
        signing_seed: [u8; 32],
        cipher_id: crate::crypto::CipherSuiteId,
    ) -> Result<Self> {
        use crate::container::header::SignMode;
        let (pubkey, sk) = crate::crypto::sign::keypair_from_seed(&signing_seed);
        let mut engine = Self::create_with_cipher_and_key(path, cipher_id, root_key)?;
        let next = ContainerHeader {
            sign_mode: SignMode::Signed,
            writer_pubkey: pubkey,
            commit_seq: engine.header.commit_seq + 1,
            ..engine.header.clone()
        };
        let next = engine.prepare_header(next)?;
        ContainerHeader::commit(&mut engine.backend, &next, Some(&engine.root_key))?;
        engine.header = next;
        engine.signing_key = Some(sk);
        Ok(engine)
    }

    /// Create a fresh **Signed** container in RAM under a specific content cipher.
    ///
    /// The in-RAM analogue of [`create_signed_with_key_and_cipher`](Engine::create_signed_with_key_and_cipher):
    /// bootstraps a growable in-memory container, derives the Ed25519 writer key
    /// from `signing_seed` (the seed never leaves the caller), flips the header to
    /// [`SignMode::Signed`](crate::container::header::SignMode::Signed) and stamps
    /// the writer pubkey.  Every record written afterwards is signed; a
    /// [`snapshot`](Engine::snapshot) round-trips through
    /// [`open_in_memory_with_key`](Engine::open_in_memory_with_key), whose read
    /// path verifies each record signature against `writer_pubkey` fail-closed.
    /// The WASM adapter's `createSigned` uses this.
    pub fn create_signed_in_memory_with_cipher_and_key(
        cipher_id: crate::crypto::CipherSuiteId,
        root_key: [u8; 32],
        signing_seed: [u8; 32],
    ) -> Result<Self> {
        use crate::container::header::SignMode;
        let (pubkey, sk) = crate::crypto::sign::keypair_from_seed(&signing_seed);
        let mut engine = Self::create_in_memory_with_cipher_and_key(cipher_id, root_key)?;
        let next = ContainerHeader {
            sign_mode: SignMode::Signed,
            writer_pubkey: pubkey,
            commit_seq: engine.header.commit_seq + 1,
            ..engine.header.clone()
        };
        let next = engine.prepare_header(next)?;
        ContainerHeader::commit(&mut engine.backend, &next, Some(&engine.root_key))?;
        engine.header = next;
        engine.signing_key = Some(sk);
        Ok(engine)
    }

    /// Open an existing **Signed** container, loading the signing key from `signing_seed`.
    pub fn open_signed_with_key(
        path: &Path,
        root_key: [u8; 32],
        signing_seed: [u8; 32],
    ) -> Result<Self> {
        use crate::container::header::SignMode;
        let mut engine = Self::open_with_key(path, root_key)?;
        if engine.header.sign_mode != SignMode::Signed {
            return Err(Error::Integrity(
                "open_signed_with_key: container is not in Signed mode".into(),
            ));
        }
        let (pubkey, sk) = crate::crypto::sign::keypair_from_seed(&signing_seed);
        if pubkey != engine.header.writer_pubkey {
            return Err(Error::Integrity(
                "signing seed does not match container writer pubkey".into(),
            ));
        }
        engine.signing_key = Some(sk);
        Ok(engine)
    }

    /// Create a new padded container at `path`.
    ///
    /// Identical to `Engine::create` but sets `pad_blocks = true` in the
    /// header (D-11, opt-in).  When `pad_blocks` is true, every content
    /// fragment's plaintext is extended to the full fragment size
    /// (`1 << fragsize_exp`) before AEAD sealing, so every block's ciphertext
    /// has a uniform length.  The residual leak is the fragment COUNT (coarse,
    /// accepted per D-11); ORAM is explicitly OUT of scope.
    pub fn create_padded(path: &Path) -> Result<Self> {
        Self::create_padded_with_key(path, PHASE1_KEY)
    }

    /// Create a new padded container at `path` under a caller-supplied root key.
    ///
    /// Identical to [`Engine::create_padded`] but keys all AEAD operations under
    /// `root_key` (per-container key) instead of the Phase-1 constant.  Used by
    /// client-side-encrypted sync when a padded container must also be keyed.
    pub fn create_padded_with_key(path: &Path, root_key: [u8; 32]) -> Result<Self> {
        let mut engine = Self::create_with_key(path, root_key)?;
        let next = ContainerHeader {
            pad_blocks: true,
            commit_seq: engine.header.commit_seq + 1,
            ..engine.header.clone()
        };
        let next = engine.prepare_header(next)?;
        ContainerHeader::commit(&mut engine.backend, &next, Some(&engine.root_key))?;
        engine.header = next;
        Ok(engine)
    }

    /// Open an existing container at `path`, rebuilding the allocator from the
    /// live set.
    pub fn open(path: &Path) -> Result<Self> {
        Self::open_with_key(path, PHASE1_KEY)
    }

    /// Open an existing container at `path` using a caller-supplied root key.
    ///
    /// Identical to [`Engine::open`] except all AEAD operations are keyed under
    /// `root_key` instead of the Phase-1 constant.  The container must have been
    /// created with the same `root_key`; otherwise catalog/record decryption will
    /// fail with an integrity error.
    pub fn open_with_key(path: &Path, root_key: [u8; 32]) -> Result<Self> {
        let backend = Backend::open(path)?;
        Self::finish_open(backend, root_key)
    }

    /// Drive the open path over an already-opened `backend` (file or RAM):
    /// load + verify the header, open the catalogs, rebuild the allocator, and
    /// replay any WAL.  Shared by [`open_with_key`](Engine::open_with_key) and
    /// [`open_in_memory_with_key`](Engine::open_in_memory_with_key).
    pub(super) fn finish_open(mut backend: Backend, root_key: [u8; 32]) -> Result<Self> {
        let header = ContainerHeader::load(&backend, Some(&root_key))?;
        // `ContainerHeader::load` reads v14 and, through `crate::alt::header`,
        // v12 and v13; any other version is rejected.  Opening never lifts: a
        // container before v14 stays as it is until its first changing
        // operation or `upgrade` (`Self::lift`).
        //
        // Security-Fix #5: in v10 the metadata cipher role is pinned to GCM.  A
        // v10 container whose `cipher` field is anything else is malformed (or a
        // downgrade attempt) — reject fail-closed.
        if header.cipher != CIPHER_AES256_GCM {
            return Err(Error::Integrity(format!(
                "open: v{} container must use GCM metadata cipher (Security-Fix #5), found cipher id {:#06x}",
                header.format_version, header.cipher
            )));
        }
        // Sealed archive (crate::archive): the catalog root names a sealed
        // index instead of a trie.  Such a container has no free space and no
        // tries to rebuild an allocator from; it is read-only by construction,
        // also when opened from bytes in RAM.
        let sealed = if crate::archive::is_sealed_index(&backend, header.roots.key_root)? {
            let index = crate::archive::SealedIndex::load(&backend, &header, &root_key)?;
            backend.set_read_only();
            Some(index)
        } else {
            None
        };
        let read_only = backend.is_read_only();
        let key_catalog = KeyCatalog::open(header.roots.key_root, header.cipher, &root_key);
        let id_catalog = IdCatalog::open(header.roots.id_root, header.cipher, &root_key);
        let alloc = Allocator::new(&backend);
        // The change set named by the header (a v12 slot decodes as
        // CHANGES_UNKNOWN: not tracked until the first commit).
        let changes = crate::version::changes::ChangeSet::from_header(
            header.changes_root,
            header.cipher,
            &root_key,
        );

        let mut engine = Engine {
            backend,
            header,
            alloc,
            key_catalog,
            id_catalog,
            changes,
            suppress_commit: false,
            unit_record_decode_count: AtomicU64::new(0),
            mount_head_decodes: AtomicU64::new(0),
            eviction_clock: Mutex::new(None),
            fragment_write_timestamps: HashMap::new(),
            content_dates: HashMap::new(),
            session_date: crate::retention::system_time_utc() - 1,
            inplace_undo_journaled: std::collections::HashSet::new(),
            dir_times: HashMap::new(),
            opened_seq: 0,
            gaps_found: false,
            drop_replaced: false,
            crash_after_tail_copy: false,
            crash_after_n_inplace: None,
            resolve_cache: Mutex::new(HashMap::new()),
            record_cache: Mutex::new(RecordCache::new(1024)),
            open_fragments: Mutex::default(),
            wal: None,
            wal_asked_for: false,
            wal_overlay: Mutex::new(HashMap::new()),
            pending_wal_applied_seq: None,
            local_alias: 0,
            binding_events: Vec::new(),
            pending_dir_removals: Vec::new(),
            conflicts: Mutex::new(None),
            commit_links: Mutex::new(HashMap::new()),
            commits_settled: None,
            root_key,
            signing_key: None,
            ranked_caps_override: None,
            writer_set: None,
            read_only,
            sealed,
            op_depth: 0,
            keep_cut: false,
            op_journal: Vec::new(),
            savepoints: 0,
            #[cfg(any(test, feature = "test-hooks"))]
            uuid_seed: None,
            key_ring: crate::crypto::key_ring::Ring::Alt(Default::default()),
            grant_integrity_key: None,
        };
        if engine.sealed.is_some() {
            return Ok(engine);
        }
        // Every record of a WriterSet container is verified against its
        // Writer-Set, so an engine without it reads nothing.  Before, only
        // the openings with a signing key or a grant loaded it, and each
        // caller of a plain opening had to (`ensure_writer_set_loaded`):
        // `fsck.sfs` reported every unit as damaged, `sfs-sync` ended each
        // F7 round.
        //
        // First the key ring, whose integrity key names the container the set
        // has to be for: version 3 in v14, version 1 or 2 or none before.
        engine.key_ring = load_key_ring(&engine.backend, &engine.header, &engine.root_key)?;
        engine.ensure_writer_set_loaded()?;
        let forward = engine.rebuild_allocator().map_err(|e| {
            // The only write on the open path is the D-17 crash-recovery undo of
            // an interrupted in-place overwrite.  A read-only open cannot apply
            // it; say so instead of a bare permission error.
            if read_only {
                if let Error::Io(io) = &e {
                    if io.kind() == std::io::ErrorKind::PermissionDenied {
                        return Error::Integrity(
                            "container needs crash recovery (interrupted in-place write); \
                             open it writable once before opening it read-only"
                                .into(),
                        );
                    }
                }
            }
            e
        })?;
        engine.opened_seq = engine.header.commit_seq;
        if !read_only {
            engine.alloc.adopt_free_parts(forward);
        }
        if engine.header.wal_region_offset != 0 {
            engine.replay_wal()?;
        }
        Ok(engine)
    }

    /// An engine over `backend` (scan recovery).
    pub(crate) fn from_backend(backend: Backend, root_key: [u8; 32]) -> Result<Self> {
        Self::finish_open(backend, root_key)
    }

    /// Whether both catalogs and the head record of every unit read.
    pub(crate) fn catalogs_and_heads_read(&self) -> bool {
        self.cat_scan_paths(&[]).is_ok()
            && self
                .cat_scan_all()
                .is_ok_and(|units| self.sealed.is_some() || units.iter().all(|(_, head)| self.read_head_record(*head).is_ok()))
    }

    /// Open an existing container at `path` **read-only**, keyed under
    /// `root_key`.
    ///
    /// The file is opened without write access, so this works for containers
    /// in read-only locations (an iOS app bundle, a read-only mount, a file
    /// with mode `0444`).  Content is read on demand with positioned reads;
    /// the container is never loaded into memory as a whole.  Every write
    /// operation on the returned engine fails and leaves the file untouched.
    ///
    /// Works for every container: a sealed archive ([`crate::archive`]) and a
    /// container written through the normal write path.  For the latter the
    /// open path is the same as [`open_with_key`](Engine::open_with_key)
    /// (header, allocator rebuild, WAL replay into RAM); a container that
    /// still needs crash recovery (an interrupted in-place write) is refused
    /// with `Error::Integrity` — open it writable once first.
    pub fn open_read_only(path: &Path, root_key: [u8; 32]) -> Result<Self> {
        let backend = Backend::open_read_only(path)?;
        Self::finish_open(backend, root_key)
    }

    /// Open the container stored in the byte range `[offset, offset + len)`
    /// of `file`, **read-only**, keyed under `root_key`.
    ///
    /// For a container inside another file — on Android an asset stored
    /// uncompressed in the APK (`AAsset_openFileDescriptor64` yields the
    /// descriptor, `offset` and `len`), or a container appended to another
    /// file.  `file` needs only read access; no lock is taken.  Reads are
    /// positioned and on demand, as with [`open_read_only`](Engine::open_read_only).
    pub fn open_read_only_section(
        file: std::fs::File,
        offset: u64,
        len: u64,
        root_key: [u8; 32],
    ) -> Result<Self> {
        let backend = Backend::open_read_only_section(file, offset, len)?;
        Self::finish_open(backend, root_key)
    }

    /// `true` if this engine refuses every write (read-only open or sealed
    /// archive).
    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    /// `true` if the container is a sealed archive ([`crate::archive`]).
    pub fn is_sealed_archive(&self) -> bool {
        self.sealed.is_some()
    }

    /// Number of files in a sealed archive (`None` for other containers).
    pub fn sealed_file_count(&self) -> Option<usize> {
        self.sealed.as_ref().map(|s| s.len())
    }
}
