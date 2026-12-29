//! Sparse 256-way byte-radix trie with **variable-length byte keys and values**,
//! stored in the container data region (D-18).
//!
//! # Keys and values
//!
//! Keys have **any length** (`&[u8]`), values are small byte slices (up to
//! [`MAX_VAL_LEN`] bytes).  The two catalogs:
//!
//! - `IdCatalog` keys on the raw 16-byte UUID, value = 8-byte record address.
//! - `KeyCatalog` keys on the **raw path bytes**, value = the full 16-byte UUID.
//!   Paths of one directory lie together, so `scan_prefix(path)` enumerates
//!   everything under it, and `path → uuid` is exact and O(depth).
//!
//! # Prefix keys (one key a proper prefix of another)
//!
//! Paths nest: `"/foo"` and `"/foo/bar"` coexist.  A node therefore carries an
//! optional **terminal value** (a value for the key that *ends exactly here*)
//! independently of its children.  `get` on a node that has children but no
//! terminal value returns `None`.  This is what lets `/foo` hold its own value
//! while `/foo/bar` lives in the subtree below it.
//!
//! # Node format
//!
//! Every node occupies **two** [`BASE_BLOCK`]-sized blocks on disk: the
//! **primary** at `primary_addr` and a **backup** at `primary_addr + BASE_BLOCK`
//! (a node that fails its CRC is read from the backup).
//!
//! ## Block layout — CIPHER_NONE (4096 bytes, little-endian)
//!
//! ```text
//! Offset   Size   Field
//!      0      4   node_magic   ([u8;4] = b"SFTr")
//!      4      1   node_kind    (0 = internal, 1 = leaf, 2 = leaf of several keys)
//!      5      3   _pad
//!      8      4   crc32        (CRC32-IEEE over bytes [0..8] ++ [12..])
//!     12   ....   payload      (see below)
//! ```
//!
//! ## Block layout — CIPHER_AES256_GCM (container format v3)
//!
//! ```text
//! Offset   Size   Field
//!      0      4   node_magic   ([u8;4] = b"SFTr")
//!      4      1   node_kind    (0 = internal, 1 = leaf, 2 = leaf of several keys)
//!      5      3   _pad
//!      8     12   nonce        (random per write)
//!     20   4076   ciphertext+tag (GCM-encrypted payload || 16-byte tag)
//! ```
//!
//! ### Internal node payload
//!
//! ```text
//! Payload offset  Size   Field
//!              0     1   term_present (0/1) — does a key end exactly at this node?
//!              1     1   term_val_len (0..=MAX_VAL_LEN)
//!              2    16   term_val  (only term_val_len bytes meaningful)
//!             18  2048   slots  (256 × u64 LE child pointers; 0 = empty)
//!           2066     2   prefix_len (u16 LE, ≤ MAX_PREFIX_LEN; format v14)
//!           2068  plen   prefix
//! ```
//!
//! The **prefix** are the key bytes between the slot this node hangs on and the
//! node itself: a run of bytes all keys below share takes one node, not one per
//! byte.  A node without a prefix has the payload of 2066 bytes the formats
//! before v14 wrote, and theirs read as nodes without one.  `put` and `remove`
//! join a chain of such nodes where they rewrite it.
//!
//! The slots around a key that no other key uses belong to a leaf too: a run of
//! equal pointers is one leaf that holds the keys of all these slots (format
//! v14).  An internal node hangs on one slot; before v14 a leaf did as well.
//!
//! ### Leaf node payload, kind 1: one key + value
//!
//! ```text
//! Payload offset  Size            Field
//!              0     2   key_len (u16 LE, ≤ MAX_KEY_LEN)
//!              2     1   val_len (u8,  ≤ MAX_VAL_LEN)
//!              3  klen   key bytes
//!        3+klen  vlen    value bytes
//! ```
//!
//! ### Leaf node payload, kind 2: several keys + values (format v14)
//!
//! ```text
//! Payload offset  Size            Field
//!              0     2   count (u16 LE, ≥ 2)
//!              2     2   common_len (u16 LE)
//!              4  clen   common: the bytes all keys begin with
//!         4+clen   ...   count × { rest_len (u16 LE), val_len (u8), rest, value }
//! ```
//!
//! A leaf holds complete keys (`common ++ rest`), in ascending order, so it can
//! move up when the nodes above it go.  One that gets larger than a node is
//! split between two slots of its run; when all its keys are in one slot, an
//! internal node comes below that slot.  One that `remove` leaves nearly empty
//! is joined with the leaf beside it.  Before v14 every key had a leaf of its
//! own: 8 KiB for the 27 bytes of a unit, and as many reads as units to list
//! them.  `Trie::pack` writes such a trie anew.
//!
//! # Copy-on-write, backup, scan_prefix — all preserved
//!
//! `put`/`remove` are **copy-on-write** (path-copying): they allocate fresh node
//! pairs for the whole modified spine up to a NEW root and never mutate a block
//! reachable from the old root.  Combined with the container header's atomic
//! commit (D-20) this gives crash-atomic publish with **one** `flush()` barrier.
//! Per-node CRC + backup copy survive for bit-rot recovery.  `scan_prefix` walks
//! the prefix bytes then does an in-order (slot 0→255, terminal-before-children)
//! DFS, so results are sorted by the raw key.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::ops::Range;
use std::sync::Mutex;

use sha2::{Digest as _, Sha256};

use crate::container::alloc::Allocator;
use crate::container::backend::{Backend, BASE_BLOCK};
use crate::container::header::BlockAddr;
use crate::container::segment::{BlockLoc, Region};
use crate::{Error, Result};

// ── Constants ─────────────────────────────────────────────────────────────────

/// 4-byte magic prefix for every trie node block.
const NODE_MAGIC: [u8; 4] = *b"SFTr";

/// Byte offset of the `node_kind` field.
const OFF_KIND: usize = 4;

/// Byte offset of the CRC32 field (u32 LE) — used for CIPHER_NONE layout only.
const OFF_CRC: usize = 8;

/// Byte offset of the payload start — used for CIPHER_NONE layout.
const OFF_PAYLOAD: usize = 12;

/// Byte offset of the GCM ciphertext-length field (u16 LE, bytes 5-6 of the pad).
const OFF_CT_LEN_GCM: usize = 5;

/// Byte offset of the 12-byte GCM nonce (where CRC was for NONE).
const OFF_NONCE_GCM: usize = 8;

/// Size of nonce for GCM nodes.
const NONCE_SIZE: usize = 12;

/// Byte offset of the GCM ciphertext (after magic(4) + kind(1) + ct_len(2) + pad(1) + nonce(12)).
const OFF_PAYLOAD_GCM: usize = 20; // 8 + 12

/// GCM overhead = ct_len_field(2) + nonce(12) + tag(16) = 30 bytes consumed from block.
/// Note: ct_len_field occupies bytes from the 3-byte pad region; nonce(12) + tag(16) = 28 bytes
/// of actual encrypted data overhead.  Payload capacity uses nonce+tag as overhead.
const GCM_OVERHEAD: usize = 28;

/// Payload capacity for GCM layout (plaintext that fits in one node block).
const PAYLOAD_CAP_GCM: usize = PAYLOAD_CAP - GCM_OVERHEAD; // 4084 - 28 = 4056

/// Node kind: internal (256 child pointers + optional terminal value).
const KIND_INTERNAL: u8 = 0;

/// Node kind: leaf (one full key + value pair).
const KIND_LEAF: u8 = 1;

/// A leaf of several keys (format v14).
const KIND_LEAVES: u8 = 2;

/// Bytes of a [`KIND_LEAVES`] payload before the common part of the keys.
const LEAVES_HEADER_SIZE: usize = 4;

/// `remove` joins a leaf smaller than this with the one beside it.
const SMALL_LEAF: usize = PAYLOAD_CAP_GCM / 4;

/// Number of child slots per internal node.
const N_SLOTS: usize = 256;

/// Size of the child-pointer table in an internal node: 256 × 8 bytes.
const SLOTS_SIZE: usize = N_SLOTS * 8;

/// Maximum value length stored in the trie (bytes).  16 covers a full UUID.
pub const MAX_VAL_LEN: usize = 16;

/// Internal-node terminal header: `term_present(1) + term_val_len(1) + term_val(16)`.
const INTERNAL_TERM_SIZE: usize = 2 + MAX_VAL_LEN;

/// Internal-node payload size: terminal header + slot table.
const INTERNAL_PAYLOAD_SIZE: usize = INTERNAL_TERM_SIZE + SLOTS_SIZE;

/// Longest prefix of an internal node: what the smaller (GCM) layout leaves.
const MAX_PREFIX_LEN: usize = PAYLOAD_CAP_GCM - INTERNAL_PAYLOAD_SIZE - 2;

/// Leaf-node fixed header: `key_len(2) + val_len(1)`.
const LEAF_HEADER_SIZE: usize = 3;

/// Total bytes available for the payload region of one block.
const PAYLOAD_CAP: usize = NODE_BLOCK_SIZE - OFF_PAYLOAD;

/// Maximum key length the trie accepts (bytes).  Bounded by the GCM leaf
/// payload capacity: a leaf must hold `LEAF_HEADER_SIZE + key + value` within
/// one block, using the smaller (GCM) layout as the binding constraint so a
/// key valid for GCM is also valid for NONE.
pub const MAX_KEY_LEN: usize = PAYLOAD_CAP_GCM - LEAF_HEADER_SIZE - MAX_VAL_LEN; // 4056 - 3 - 16 = 4037

/// Defensive traversal bounds against a hostile container (C-11; mirrors the
/// kernel driver's `SFS_TRIE_MAX_DEPTH` / `SFS_TRIE_NODE_BUDGET`). A byte-per-
/// level trie is at most `MAX_KEY_LEN` deep, so a chain deeper than this cap is
/// adversarial and is rejected fail-closed instead of overflowing the stack.
/// A walk ends with an `Integrity` error at the first node it reaches a second
/// time ([`visit_once`]), so a cyclic/DAG child graph does not spin.
const TRIE_MAX_DEPTH: usize = MAX_KEY_LEN + 64;

/// Notes `addr` as visited; an error if it was before: no tree.  Before, a walk
/// ended after a million nodes, and a container with more could not be listed.
fn visit_once(seen: &mut HashSet<BlockAddr>, addr: BlockAddr) -> Result<()> {
    if !seen.insert(addr) {
        return Err(Error::Integrity(format!("trie node at {addr:#x} reached twice: cyclic node graph")));
    }
    Ok(())
}

/// Total used bytes in the node block.
const NODE_BLOCK_SIZE: usize = BASE_BLOCK as usize;

/// How many bytes to allocate for one node: primary + backup = 2 × BASE_BLOCK.
const NODE_ALLOC_SIZE: u32 = 2 * BASE_BLOCK;

// ── Crypto context (D5-0.3) ───────────────────────────────────────────────────

/// Crypto context for trie node encryption (D5-0.3).
///
/// Computed once at `Trie::create` / `Trie::open` and threaded into all node
/// I/O operations so the trie layer is cipher-agile.
///
/// For `CIPHER_AES256_GCM` every node block is encrypted at rest using the
/// metadata subkey `K_m = derive_meta_key(container_key)` and a fresh random
/// 12-byte nonce stored alongside the ciphertext.
///
/// For `CIPHER_NONE` the legacy CRC-based plaintext layout is used unchanged.
#[derive(Clone, Debug)]
pub(crate) struct NodeCrypto {
    /// Metadata subkey K_m = derive_meta_key(container_key).
    pub(crate) meta_key: [u8; 32],
    /// Container cipher suite ID.
    pub(crate) cipher: crate::crypto::CipherSuiteId,
}

impl NodeCrypto {
    /// Build a `NodeCrypto` from the container cipher and the raw container key.
    pub(crate) fn new(cipher: crate::crypto::CipherSuiteId, container_key: &[u8; 32]) -> Self {
        NodeCrypto {
            meta_key: crate::crypto::derive_meta_key(container_key),
            cipher,
        }
    }
}

// ── Public UUID + hash128 ─────────────────────────────────────────────────────

/// A 128-bit unique identifier (16 raw bytes).
///
/// Generated via OS-RNG ([`new_uuid`]); stable for the lifetime of a unit.
pub type Uuid = [u8; 16];

/// Generate a fresh UUID using OS random bytes (v4-style, coordination-free).
///
/// # Panics
///
/// Panics if the OS refuses to provide entropy (extremely rare).
pub fn new_uuid() -> Uuid {
    let mut buf = [0u8; 16];
    getrandom::fill(&mut buf).expect("OS entropy unavailable");
    buf
}

/// Compute a stable 128-bit hash of a byte-slice key (SHA-256 truncated to 16
/// bytes).
///
/// Retained for callers/tests that still want a fixed-width digest key; the
/// catalogs no longer hash paths (`KeyCatalog` keys on raw path bytes, which
/// keeps the locality `scan_prefix` needs).
pub fn hash128(key: &[u8]) -> [u8; 16] {
    let digest = Sha256::digest(key);
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

// ── Node serialisation ────────────────────────────────────────────────────────

/// Build the AAD for GCM trie node encryption.
///
/// AAD = `addr(8 LE) || kind(1)` — binds the ciphertext to its block address
/// and node kind so a relocated or type-confused block fails authentication.
fn node_aad(addr: BlockAddr, kind: u8) -> [u8; 9] {
    let mut aad = [0u8; 9];
    aad[..8].copy_from_slice(&addr.to_le_bytes());
    aad[8] = kind;
    aad
}

/// Serialise and write a node block (no flush), branching on `crypto.cipher`.
///
/// - `CIPHER_AES256_GCM`: stores nonce at [`OFF_NONCE_GCM`] and GCM ciphertext
///   at [`OFF_PAYLOAD_GCM`]; no CRC.
/// - `CIPHER_NONE` (and any other id): stores a CRC32 at [`OFF_CRC`] and
///   plaintext payload at [`OFF_PAYLOAD`] (legacy v1/v2 layout).
///
/// Each call generates its own fresh random nonce independently.
fn write_node_block(
    b: &mut Backend,
    addr: BlockAddr,
    crypto: &NodeCrypto,
    kind: u8,
    payload: &[u8],
) -> Result<()> {
    use crate::crypto::{AeadAes256Gcm, CIPHER_AES256_GCM};

    if crypto.cipher == CIPHER_AES256_GCM {
        // GCM path: magic(4) + kind(1) + ct_len(2) + pad(1) + nonce(12) + ct+tag(payload+16)
        assert!(
            payload.len() <= PAYLOAD_CAP_GCM,
            "node payload too large for GCM layout"
        );
        let mut block = [0u8; NODE_BLOCK_SIZE];
        block[..4].copy_from_slice(&NODE_MAGIC);
        block[OFF_KIND] = kind;

        // Fresh random nonce per write.
        let mut nonce = [0u8; NONCE_SIZE];
        getrandom::fill(&mut nonce).expect("OS entropy unavailable");
        block[OFF_NONCE_GCM..OFF_NONCE_GCM + NONCE_SIZE].copy_from_slice(&nonce);

        let aad = node_aad(addr, kind);
        let ct = AeadAes256Gcm::seal_with_nonce(&crypto.meta_key, &nonce, &aad, payload);
        // ct = ciphertext || 16-byte tag
        debug_assert_eq!(ct.len(), payload.len() + 16);

        // Store ct.len() as u16 LE in the pad bytes [5..7].
        let ct_len_u16 = ct.len() as u16;
        block[OFF_CT_LEN_GCM..OFF_CT_LEN_GCM + 2].copy_from_slice(&ct_len_u16.to_le_bytes());

        block[OFF_PAYLOAD_GCM..OFF_PAYLOAD_GCM + ct.len()].copy_from_slice(&ct);
        b.write_at(addr, &block)
    } else {
        // CIPHER_NONE / plaintext path (legacy CRC layout).
        assert!(
            OFF_PAYLOAD + payload.len() <= NODE_BLOCK_SIZE,
            "node payload too large"
        );
        let mut block = [0u8; NODE_BLOCK_SIZE];
        block[..4].copy_from_slice(&NODE_MAGIC);
        block[OFF_KIND] = kind;
        block[OFF_PAYLOAD..OFF_PAYLOAD + payload.len()].copy_from_slice(payload);
        let crc = node_crc(&block);
        block[OFF_CRC..OFF_CRC + 4].copy_from_slice(&crc.to_le_bytes());
        b.write_at(addr, &block)
    }
}

/// CRC32 for a node block (covers all bytes except the CRC field itself).
fn node_crc(block: &[u8; NODE_BLOCK_SIZE]) -> u32 {
    let mut h = crc32fast::Hasher::new();
    h.update(&block[..OFF_CRC]);
    h.update(&block[OFF_CRC + 4..]);
    h.finalize()
}

/// Validate a raw node block (magic + CRC) — used for CIPHER_NONE layout.
fn validate_node_block(block: &[u8; NODE_BLOCK_SIZE]) -> std::result::Result<(), &'static str> {
    if block[..4] != NODE_MAGIC {
        return Err("bad magic");
    }
    let stored = u32::from_le_bytes(block[OFF_CRC..OFF_CRC + 4].try_into().unwrap());
    if stored != node_crc(block) {
        return Err("CRC mismatch");
    }
    Ok(())
}

/// Read a node block, falling back to the backup if the primary is corrupt.
///
/// Returns a block in the **NONE layout** (magic + kind + CRC + plaintext
/// payload) regardless of the on-disk format, so all callers that parse
/// `block[OFF_KIND]`, `decode_entries(&block)`, and `Internal::decode(&block)` work
/// identically for both cipher modes.
///
/// For `CIPHER_AES256_GCM` the function decrypts the ciphertext in the returned
/// block, rebuilding a virtual NONE-layout block that callers can parse normally.
fn read_node_with_backup(
    b: &Backend,
    primary_addr: BlockAddr,
    crypto: &NodeCrypto,
) -> Result<[u8; NODE_BLOCK_SIZE]> {
    use crate::crypto::CIPHER_AES256_GCM;

    let backup_addr = primary_addr + BASE_BLOCK as u64;

    if crypto.cipher == CIPHER_AES256_GCM {
        // GCM path: try primary, then backup; authenticate each independently.
        let primary_result = try_read_gcm_block(b, primary_addr, crypto);
        if let Ok(block) = primary_result {
            return Ok(block);
        }
        // Primary failed — try backup.
        try_read_gcm_block(b, backup_addr, crypto).map_err(|_| {
            Error::Integrity(format!(
                "node at {primary_addr:#x}: both primary and backup GCM authentication failed"
            ))
        })
    } else {
        // CIPHER_NONE / plaintext path.
        let mut primary = [0u8; NODE_BLOCK_SIZE];
        if b.read_at(primary_addr, &mut primary).is_ok()
            && validate_node_block(&primary).is_ok()
        {
            return Ok(primary);
        }
        let mut backup = [0u8; NODE_BLOCK_SIZE];
        b.read_at(backup_addr, &mut backup)?;
        validate_node_block(&backup).map_err(|e| {
            Error::Integrity(format!(
                "node at {primary_addr:#x}: both primary and backup corrupt ({e})"
            ))
        })?;
        Ok(backup)
    }
}

/// Whether the block at `addr` is a catalog node that opens with `crypto`.
pub(crate) fn is_node(b: &Backend, addr: BlockAddr, crypto: &NodeCrypto) -> bool {
    if crypto.cipher == crate::crypto::CIPHER_AES256_GCM {
        return try_read_gcm_block(b, addr, crypto).is_ok();
    }
    let mut raw = [0u8; NODE_BLOCK_SIZE];
    b.read_at(addr, &mut raw).is_ok() && validate_node_block(&raw).is_ok()
}

/// Try to read and GCM-authenticate a single trie node block at `addr`.
///
/// On success returns a virtual **NONE-layout** block (magic + kind + zeros at
/// CRC position + decrypted payload) so callers can share the same `decode_entries`
/// / `Internal::decode` paths.
fn try_read_gcm_block(
    b: &Backend,
    addr: BlockAddr,
    crypto: &NodeCrypto,
) -> Result<[u8; NODE_BLOCK_SIZE]> {
    use crate::crypto::AeadAes256Gcm;

    let mut raw = [0u8; NODE_BLOCK_SIZE];
    b.read_at(addr, &mut raw)?;

    // Check magic first (cheap guard before cryptographic work).
    if raw[..4] != NODE_MAGIC {
        return Err(Error::Integrity("bad magic".into()));
    }

    let kind = raw[OFF_KIND];

    // Read the ciphertext length stored in the pad bytes [5..7].
    let ct_len = u16::from_le_bytes(raw[OFF_CT_LEN_GCM..OFF_CT_LEN_GCM + 2].try_into().unwrap())
        as usize;
    if ct_len < 16 || OFF_PAYLOAD_GCM + ct_len > NODE_BLOCK_SIZE {
        return Err(Error::Integrity("GCM node: ct_len out of range".into()));
    }

    let nonce: [u8; NONCE_SIZE] = raw[OFF_NONCE_GCM..OFF_NONCE_GCM + NONCE_SIZE]
        .try_into()
        .unwrap();

    // The ciphertext occupies exactly ct_len bytes starting at OFF_PAYLOAD_GCM.
    let ct_slice = &raw[OFF_PAYLOAD_GCM..OFF_PAYLOAD_GCM + ct_len];
    let aad = node_aad(addr, kind);
    let plaintext = AeadAes256Gcm::open_with_nonce(&crypto.meta_key, &nonce, &aad, ct_slice)?;

    // Rebuild a virtual NONE-layout block from the decrypted payload.
    let mut vblock = [0u8; NODE_BLOCK_SIZE];
    vblock[..4].copy_from_slice(&NODE_MAGIC);
    vblock[OFF_KIND] = kind;
    // OFF_CRC (bytes 8..12) left as zero — not used for GCM blocks.
    if !plaintext.is_empty() {
        let copy_len = plaintext.len().min(PAYLOAD_CAP);
        vblock[OFF_PAYLOAD..OFF_PAYLOAD + copy_len].copy_from_slice(&plaintext[..copy_len]);
    }
    Ok(vblock)
}

/// Write a node to backup (first) then primary (second) **without** flush — the
/// CoW allocation primitive.  Durability is the write path's single barrier.
fn write_node_pair_no_flush(
    b: &mut Backend,
    primary_addr: BlockAddr,
    crypto: &NodeCrypto,
    kind: u8,
    payload: &[u8],
) -> Result<()> {
    let backup_addr = primary_addr + BASE_BLOCK as u64;
    write_node_block(b, backup_addr, crypto, kind, payload)?;
    write_node_block(b, primary_addr, crypto, kind, payload)
}

/// Write a node to backup → flush → primary → flush (used by `Trie::create`).
fn write_node_with_backup(
    b: &mut Backend,
    primary_addr: BlockAddr,
    crypto: &NodeCrypto,
    kind: u8,
    payload: &[u8],
) -> Result<()> {
    let backup_addr = primary_addr + BASE_BLOCK as u64;
    write_node_block(b, backup_addr, crypto, kind, payload)?;
    b.flush()?;
    write_node_block(b, primary_addr, crypto, kind, payload)?;
    b.flush()
}

// ── Internal node model ─────────────────────────────────────────────────────────

/// Decoded internal node: a prefix, an optional terminal value and 256 child
/// pointers.
struct Internal {
    /// The key bytes between the parent's slot and this node.
    prefix: Vec<u8>,
    /// Value for the key that ends exactly at this node (prefix-key support).
    term: Option<Vec<u8>>,
    slots: [u64; N_SLOTS],
}

impl Internal {
    fn empty() -> Self {
        Internal {
            prefix: Vec::new(),
            term: None,
            slots: [0u64; N_SLOTS],
        }
    }

    fn decode(block: &[u8; NODE_BLOCK_SIZE]) -> Result<Self> {
        let (p, rest) = block[OFF_PAYLOAD..].split_at(INTERNAL_PAYLOAD_SIZE);
        let term = if p[0] != 0 {
            let vlen = p[1] as usize;
            Some(p[2..2 + vlen].to_vec())
        } else {
            None
        };
        let mut slots = [0u64; N_SLOTS];
        let slot_bytes = &p[INTERNAL_TERM_SIZE..INTERNAL_TERM_SIZE + SLOTS_SIZE];
        for (i, chunk) in slot_bytes.chunks_exact(8).enumerate() {
            slots[i] = u64::from_le_bytes(chunk.try_into().unwrap());
        }
        let plen = u16::from_le_bytes([rest[0], rest[1]]) as usize;
        if plen > MAX_PREFIX_LEN {
            return Err(Error::Integrity(format!("internal node prefix_len={plen} exceeds {MAX_PREFIX_LEN}")));
        }
        Ok(Internal { prefix: rest[2..2 + plen].to_vec(), term, slots })
    }

    fn encode(&self) -> Vec<u8> {
        let mut p = vec![0u8; INTERNAL_PAYLOAD_SIZE];
        if let Some(v) = &self.term {
            debug_assert!(v.len() <= MAX_VAL_LEN);
            p[0] = 1;
            p[1] = v.len() as u8;
            p[2..2 + v.len()].copy_from_slice(v);
        }
        for (i, &slot) in self.slots.iter().enumerate() {
            let off = INTERNAL_TERM_SIZE + i * 8;
            p[off..off + 8].copy_from_slice(&slot.to_le_bytes());
        }
        if !self.prefix.is_empty() {
            assert!(self.prefix.len() <= MAX_PREFIX_LEN, "node prefix too long");
            p.extend_from_slice(&(self.prefix.len() as u16).to_le_bytes());
            p.extend_from_slice(&self.prefix);
        }
        p
    }

    /// Number of prefix bytes `rest` starts with.
    fn matching(&self, rest: &[u8]) -> usize {
        self.prefix.iter().zip(rest).take_while(|(a, b)| a == b).count()
    }

    /// This node, the only child (at `slot`) of `parent`, in the place of
    /// both; `Err(self)` when the joined prefix does not fit into a node.
    fn joined(mut self: Box<Self>, parent: &Internal, slot: u8) -> std::result::Result<Box<Self>, Box<Self>> {
        if parent.prefix.len() + 1 + self.prefix.len() > MAX_PREFIX_LEN {
            return Err(self);
        }
        let mut prefix = parent.prefix.clone();
        prefix.push(slot);
        prefix.append(&mut self.prefix);
        self.prefix = prefix;
        Ok(self)
    }

    /// True if this node carries no value and no children (fully empty after a
    /// removal) — such a node can be pruned by the caller.
    fn is_empty(&self) -> bool {
        self.term.is_none() && self.slots.iter().all(|&s| s == 0)
    }

    /// The child at `slot` (address 0: none) and the slots it has.
    fn child(&self, slot: u8) -> Child {
        let at = slot as usize;
        let addr = self.slots[at];
        if addr == 0 {
            return Child { addr, lo: at, hi: at };
        }
        let lo = self.slots[..at].iter().rposition(|&c| c != addr).map_or(0, |i| i + 1);
        let hi = self.slots[at..].iter().position(|&c| c != addr).map_or(N_SLOTS, |i| at + i) - 1;
        Child { addr, lo, hi }
    }

    /// Every child once, in the order of the slots.
    fn children(&self) -> Vec<Child> {
        let mut out = Vec::new();
        let mut at = 0;
        while at < N_SLOTS {
            let child = self.child(at as u8);
            at = child.hi + 1;
            if child.addr != 0 {
                out.push(child);
            }
        }
        out
    }

    /// The leaf at `addr` in the slots `lo..=hi` and the free ones around them.
    fn set_leaf(&mut self, mut lo: usize, mut hi: usize, addr: BlockAddr) {
        while lo > 0 && self.slots[lo - 1] == 0 {
            lo -= 1;
        }
        while hi + 1 < N_SLOTS && self.slots[hi + 1] == 0 {
            hi += 1;
        }
        self.slots[lo..=hi].fill(addr);
    }

    /// The node for `entries` (at least two, sorted), which share `at` bytes,
    /// without its children; with the entries that go below it and the length
    /// of the key bytes up to its slots.
    fn over(entries: &[Entry], at: usize) -> (Self, &[Entry], usize) {
        let mut node = Internal::empty();
        let end = common_len(entries);
        node.prefix = entries[0].0[at..end].to_vec();
        if entries[0].0.len() == end {
            node.term = Some(entries[0].1.clone());
            return (node, &entries[1..], end);
        }
        (node, entries, end)
    }
}

/// A child of an internal node and the slots it has: one, or, for a leaf, a run
/// of them.
#[derive(Clone, Copy)]
struct Child {
    addr: BlockAddr,
    lo: usize,
    hi: usize,
}

impl Child {
    /// Its block.  An internal node in several slots is no trie: the bytes of
    /// its keys would depend on the way to it.
    fn read(&self, b: &Backend, crypto: &NodeCrypto) -> Result<[u8; NODE_BLOCK_SIZE]> {
        let block = read_node_with_backup(b, self.addr, crypto)?;
        if block[OFF_KIND] == KIND_INTERNAL && self.lo != self.hi {
            return Err(Error::Integrity(format!("internal node {:#x} in several slots", self.addr)));
        }
        Ok(block)
    }
}

// ── Leaves ───────────────────────────────────────────────────────────────────

/// A key and its value.
type Entry = (Vec<u8>, Vec<u8>);

/// Number of bytes all keys of `entries` (sorted) begin with.
fn common_len(entries: &[Entry]) -> usize {
    let (Some((first, _)), Some((last, _))) = (entries.first(), entries.last()) else { return 0 };
    first.iter().zip(last).take_while(|(a, b)| a == b).count()
}

/// Payload length of a leaf with `entries` (sorted).
fn leaf_len(entries: &[Entry]) -> usize {
    if let [(key, val)] = entries {
        return LEAF_HEADER_SIZE + key.len() + val.len();
    }
    let common = common_len(entries);
    LEAVES_HEADER_SIZE + common + entries.iter().map(|(k, v)| LEAF_HEADER_SIZE + k.len() - common + v.len()).sum::<usize>()
}

/// `Err` unless every key of `entries`, read from more than one node, is larger
/// than the one before.
fn sorted(entries: &[Entry]) -> Result<()> {
    if entries.windows(2).all(|w| w[0].0 < w[1].0) {
        return Ok(());
    }
    Err(Error::Integrity("trie: keys out of order".into()))
}

fn fits(entries: &[Entry]) -> bool {
    leaf_len(entries) <= PAYLOAD_CAP_GCM
}

/// Calls `f` with `(common, rest, value)` for each entry of a leaf, in order,
/// until it returns `false`.
fn each_entry<'b>(block: &'b [u8; NODE_BLOCK_SIZE], f: &mut dyn FnMut(&'b [u8], &'b [u8], &'b [u8]) -> bool) -> Result<()> {
    let bad = |what: &str| Error::Integrity(format!("leaf node: {what}"));
    let p = &block[OFF_PAYLOAD..];
    let u16_at = |at: usize| p.get(at..at + 2).map(|b| u16::from_le_bytes([b[0], b[1]]) as usize);
    let (count, common, mut at) = match block[OFF_KIND] {
        KIND_LEAF => (1, &p[..0], 0),
        KIND_LEAVES => {
            let (count, clen) = (u16_at(0).unwrap_or(0), u16_at(2).unwrap_or(0));
            let common = p.get(LEAVES_HEADER_SIZE..LEAVES_HEADER_SIZE + clen).ok_or_else(|| bad("common part exceeds the payload"))?;
            if count < 2 {
                return Err(bad("fewer than two entries"));
            }
            (count, common, LEAVES_HEADER_SIZE + clen)
        }
        kind => return Err(bad(&format!("unknown kind {kind}"))),
    };
    let mut last: Option<&[u8]> = None;
    for _ in 0..count {
        let klen = u16_at(at).ok_or_else(|| bad("entry exceeds the payload"))?;
        let vlen = *p.get(at + 2).ok_or_else(|| bad("entry exceeds the payload"))? as usize;
        if common.len() + klen > MAX_KEY_LEN {
            return Err(bad(&format!("klen={klen} exceeds MAX_KEY_LEN={MAX_KEY_LEN}")));
        }
        if vlen > MAX_VAL_LEN {
            return Err(bad(&format!("vlen={vlen} exceeds MAX_VAL_LEN={MAX_VAL_LEN}")));
        }
        at += LEAF_HEADER_SIZE;
        let rest = p.get(at..at + klen).ok_or_else(|| bad(&format!("klen={klen} exceeds payload")))?;
        let val = p.get(at + klen..at + klen + vlen).ok_or_else(|| bad(&format!("vlen={vlen} exceeds payload")))?;
        at += klen + vlen;
        if last.is_some_and(|l| l >= rest) {
            return Err(bad("keys out of order"));
        }
        last = Some(rest);
        if !f(common, rest, val) {
            break;
        }
    }
    Ok(())
}

/// The entries of a leaf of either kind.
fn decode_entries(block: &[u8; NODE_BLOCK_SIZE]) -> Result<Vec<Entry>> {
    let mut out = Vec::new();
    each_entry(block, &mut |common, rest, val| {
        out.push(([common, rest].concat(), val.to_vec()));
        true
    })?;
    Ok(out)
}

/// The value of `key` in a leaf.
fn find_in_leaf(block: &[u8; NODE_BLOCK_SIZE], key: &[u8]) -> Result<Option<Vec<u8>>> {
    let mut found = None;
    each_entry(block, &mut |common, rest, val| {
        let Some(want) = key.strip_prefix(common) else { return false };
        if want == rest {
            found = Some(val.to_vec());
        }
        want > rest
    })?;
    Ok(found)
}

/// Kind and payload of the leaf with `entries` (sorted, at least one, they fit).
fn encode_entries(entries: &[Entry]) -> (u8, Vec<u8>) {
    if let [(key, val)] = entries {
        return (KIND_LEAF, encode_leaf(key, val));
    }
    let common = common_len(entries);
    let mut p = Vec::with_capacity(leaf_len(entries));
    p.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    p.extend_from_slice(&(common as u16).to_le_bytes());
    p.extend_from_slice(&entries[0].0[..common]);
    for (key, val) in entries {
        p.extend_from_slice(&encode_leaf(&key[common..], val));
    }
    (KIND_LEAVES, p)
}

/// The payload of a leaf of one key, or an entry of one of several.
fn encode_leaf(key: &[u8], val: &[u8]) -> Vec<u8> {
    debug_assert!(key.len() <= MAX_KEY_LEN);
    debug_assert!(val.len() <= MAX_VAL_LEN);
    let mut p = Vec::with_capacity(LEAF_HEADER_SIZE + key.len() + val.len());
    p.extend_from_slice(&(key.len() as u16).to_le_bytes());
    p.push(val.len() as u8);
    p.extend_from_slice(key);
    p.extend_from_slice(val);
    p
}

/// Allocate + write a node pair, flushing (used by `Trie::create`).
fn alloc_and_write_node(
    b: &mut Backend,
    a: &mut Allocator,
    crypto: &NodeCrypto,
    kind: u8,
    payload: &[u8],
) -> Result<BlockAddr> {
    let loc = a.alloc_aligned(b, NODE_ALLOC_SIZE, Region::CatalogHead)?;
    a.note_node_pair();
    write_node_with_backup(b, loc.addr, crypto, kind, payload)?;
    Ok(loc.addr)
}

/// Allocate + write a fresh node pair **without** flush — the CoW primitive.
fn alloc_and_write_node_cow(
    b: &mut Backend,
    a: &mut Allocator,
    crypto: &NodeCrypto,
    kind: u8,
    payload: &[u8],
) -> Result<BlockAddr> {
    let loc = a.alloc_aligned(b, NODE_ALLOC_SIZE, Region::CatalogHead)?;
    a.note_node_pair();
    crate::prof_add!(NODE_PAIRS, 1);
    write_node_pair_no_flush(b, loc.addr, crypto, kind, payload)?;
    Ok(loc.addr)
}

fn alloc_internal_cow(
    b: &mut Backend,
    a: &mut Allocator,
    crypto: &NodeCrypto,
    node: Internal,
) -> Result<BlockAddr> {
    let mut node = node;
    // A prefix longer than a node holds goes over several.
    while node.prefix.len() > MAX_PREFIX_LEN {
        let mut above = Internal::empty();
        let own = node.prefix.split_off(node.prefix.len() - MAX_PREFIX_LEN);
        let slot = node.prefix.pop().expect("longer than MAX_PREFIX_LEN");
        above.prefix = std::mem::replace(&mut node.prefix, own);
        above.slots[slot as usize] = alloc_and_write_node_cow(b, a, crypto, KIND_INTERNAL, &node.encode())?;
        node = above;
    }
    alloc_and_write_node_cow(b, a, crypto, KIND_INTERNAL, &node.encode())
}

/// A rewritten subtree on the way up to the root.
enum Subtree {
    /// Nothing is left; the parent clears its slot.
    Empty,
    /// A leaf on disk.
    Leaf(BlockAddr),
    /// An internal node not written yet: its parent may join it.
    Node(Box<Internal>),
}

impl Subtree {
    /// Its block address (0 for `Empty`), written if it was not.
    fn write(self, b: &mut Backend, a: &mut Allocator, crypto: &NodeCrypto) -> Result<BlockAddr> {
        match self {
            Subtree::Empty => Ok(0),
            Subtree::Leaf(addr) => Ok(addr),
            Subtree::Node(node) => alloc_internal_cow(b, a, crypto, *node),
        }
    }

    /// The parent `node` with this subtree in the slots `lo..=hi`: a node of its
    /// own, or, when nothing else is below it, joined with the subtree.
    fn under(self, b: &mut Backend, a: &mut Allocator, crypto: &NodeCrypto, mut node: Internal, lo: usize, hi: usize) -> Result<Subtree> {
        node.slots[lo..=hi].fill(0);
        let alone = node.is_empty();
        match self {
            Subtree::Empty if alone => return Ok(Subtree::Empty),
            Subtree::Empty => {}
            Subtree::Leaf(_) if alone => return Ok(self),
            Subtree::Leaf(addr) => node.set_leaf(lo, hi, addr),
            Subtree::Node(child) => {
                let child = if alone {
                    match child.joined(&node, lo as u8) {
                        Ok(joined) => return Ok(Subtree::Node(joined)),
                        Err(child) => child,
                    }
                } else {
                    child
                };
                node.slots[lo] = alloc_internal_cow(b, a, crypto, *child)?;
            }
        }
        Ok(Subtree::Node(Box::new(node)))
    }
}

/// Writes the leaf with `entries` (sorted, at least one, they fit).
fn alloc_leaf_cow(b: &mut Backend, a: &mut Allocator, crypto: &NodeCrypto, entries: &[Entry]) -> Result<BlockAddr> {
    let (kind, payload) = encode_entries(entries);
    alloc_and_write_node_cow(b, a, crypto, kind, &payload)
}

/// Where to split `entries`, whose keys differ in the byte at `at`: between two
/// values of that byte, as near to the middle as they allow.
fn middle(entries: &[Entry], at: usize) -> usize {
    let len = |e: &Entry| LEAF_HEADER_SIZE + e.0.len() + e.1.len();
    let total: usize = entries.iter().map(len).sum();
    let (mut left, mut best) = (0, (usize::MAX, 1));
    for i in 1..entries.len() {
        left += len(&entries[i - 1]);
        if entries[i].0[at] != entries[i - 1].0[at] {
            best = best.min((left.abs_diff(total - left), i));
        }
    }
    best.1
}

/// `node` with `entries` (sorted, all longer than `at` bytes and equal in them)
/// in its slots `lo..=hi`, which are selected by the byte at `at`.
///
/// A work list instead of a recursion: keys within keys go up to MAX_KEY_LEN
/// nodes deep (see [`Trie::get`]).
#[allow(clippy::too_many_arguments)]
fn fill(b: &mut Backend, a: &mut Allocator, crypto: &NodeCrypto, node: Internal, entries: &[Entry], at: usize, lo: usize, hi: usize) -> Result<Box<Internal>> {
    enum Work<'e> {
        /// `entries` into the slots of `open[to]`.
        Fill { to: usize, entries: &'e [Entry], at: usize, lo: usize, hi: usize },
        /// The last of `open` is complete and goes into this slot of `open[to]`.
        Write { to: usize, slot: usize },
    }
    if let (Some(first), Some(last)) = (entries.first(), entries.last()) {
        // `entries` can come from a leaf that is not in its place.
        let in_place = common_len(entries) >= at && first.0.len() > at && first.0[at] as usize >= lo && last.0[at] as usize <= hi;
        if !in_place {
            return Err(Error::Integrity("leaf node: a key that does not belong there".into()));
        }
    }
    let mut open = vec![Box::new(node)];
    let mut work = vec![Work::Fill { to: 0, entries, at, lo, hi }];
    while let Some(next) = work.pop() {
        match next {
            Work::Write { to, slot } => {
                let node = open.pop().expect("one open node per Write");
                open[to].slots[slot] = alloc_internal_cow(b, a, crypto, *node)?;
            }
            Work::Fill { to, entries, at, lo, hi } => {
                open[to].slots[lo..=hi].fill(0);
                let (Some(first), Some(last)) = (entries.first(), entries.last()) else { continue };
                let (first, last) = (first.0[at] as usize, last.0[at] as usize);
                if fits(entries) {
                    open[to].slots[lo..=hi].fill(alloc_leaf_cow(b, a, crypto, entries)?);
                } else if first == last {
                    let (node, below, at) = Internal::over(entries, at + 1);
                    open.push(Box::new(node));
                    work.push(Work::Write { to, slot: first });
                    work.push(Work::Fill { to: open.len() - 1, entries: below, at, lo: 0, hi: N_SLOTS - 1 });
                } else {
                    let (left, right) = entries.split_at(middle(entries, at));
                    let cut = left[left.len() - 1].0[at] as usize;
                    work.push(Work::Fill { to, entries: right, at, lo: cut + 1, hi });
                    work.push(Work::Fill { to, entries: left, at, lo, hi: cut });
                }
            }
        }
    }
    Ok(open.pop().expect("the node itself"))
}

/// The subtree with all of `entries` (sorted).
fn build(b: &mut Backend, a: &mut Allocator, crypto: &NodeCrypto, entries: &[Entry]) -> Result<Subtree> {
    if entries.is_empty() {
        return Ok(Subtree::Node(Box::new(Internal::empty())));
    }
    if fits(entries) {
        return Ok(Subtree::Leaf(alloc_leaf_cow(b, a, crypto, entries)?));
    }
    let (node, below, at) = Internal::over(entries, 0);
    Ok(Subtree::Node(fill(b, a, crypto, node, below, at, 0, N_SLOTS - 1)?))
}

/// An internal node on the way down to a change.
struct Step {
    addr: BlockAddr,
    node: Internal,
    /// The slots of the child the way goes on to.
    lo: usize,
    hi: usize,
    /// Number of key bytes up to the node's slots.
    end: usize,
}

/// Return a superseded CoW node's block pair to the allocator.
///
/// A node allocated in the current transaction goes back at once, for a
/// later put in the same batch: no committed root names it.  Any other node is
/// part of the committed state and is released with the header commit that
/// replaces it ([`Allocator::retire_block`]).  Before, it stayed allocated
/// until the next open, and a mounted container grew with every change of a
/// name or of metadata.
#[inline]
fn free_node_cow(a: &mut Allocator, node_addr: BlockAddr) {
    let loc = BlockLoc { addr: node_addr, len: NODE_ALLOC_SIZE };
    if !a.free_reclaimable(loc) {
        a.retire_block(loc);
    }
}

fn check_bounds(key: &[u8], val: &[u8]) -> Result<()> {
    if key.len() > MAX_KEY_LEN {
        return Err(Error::Integrity(format!(
            "trie key too long: {} > {MAX_KEY_LEN}",
            key.len()
        )));
    }
    if val.len() > MAX_VAL_LEN {
        return Err(Error::Integrity(format!(
            "trie value too long: {} > {MAX_VAL_LEN}",
            val.len()
        )));
    }
    Ok(())
}

// ── Trie ─────────────────────────────────────────────────────────────────────

/// A sparse 256-way byte-radix trie over variable-length keys/values (D-18).
///
/// Anchored by a single `root` block address; persist `root()` into
/// `ContainerHeader.roots` via `ContainerHeader::commit`.
pub struct Trie {
    root: BlockAddr,
    /// Crypto context for node I/O — set at create/open, threaded into all
    /// read/write helpers.
    crypto: NodeCrypto,
}

impl Trie {
    /// Create a new empty trie (an empty internal root node).
    pub fn create(
        b: &mut Backend,
        a: &mut Allocator,
        cipher: crate::crypto::CipherSuiteId,
        container_key: &[u8; 32],
    ) -> Result<Self> {
        let crypto = NodeCrypto::new(cipher, container_key);
        let root = alloc_and_write_node(b, a, &crypto, KIND_INTERNAL, &Internal::empty().encode())?;
        Ok(Trie { root, crypto })
    }

    /// Reconstruct a `Trie` from a previously-persisted root block address.
    pub fn open(
        root: BlockAddr,
        cipher: crate::crypto::CipherSuiteId,
        container_key: &[u8; 32],
    ) -> Self {
        Trie {
            root,
            crypto: NodeCrypto::new(cipher, container_key),
        }
    }

    /// Return the block address of this trie's root node (primary copy).
    pub fn root(&self) -> BlockAddr {
        self.root
    }

    /// Park every node of this trie for release at the next successful header
    /// commit ([`Allocator::retire_block`]).  For a trie the next header no
    /// longer references (the change set after a commit).
    pub(crate) fn retire_all_nodes(&self, b: &Backend, a: &mut Allocator) -> Result<()> {
        Trie::visit_nodes(b, self.root, &self.crypto, &mut |addr| {
            a.retire_block(BlockLoc { addr, len: NODE_ALLOC_SIZE });
        })
    }

    /// Copies every node in `from` to a newly allocated block
    /// ([`crate::version::store::Engine::gc`]).  The content stays; the replaced
    /// nodes are released like those of a put.
    pub(crate) fn compact(&mut self, b: &mut Backend, a: &mut Allocator, from: &Range<u64>) -> Result<()> {
        // A parent comes before its children in the visit, so backwards every
        // child is done before its parent.
        let mut order = Vec::new();
        Trie::visit_nodes(b, self.root, &self.crypto, &mut |addr| order.push(addr))?;
        let mut moved: HashMap<BlockAddr, BlockAddr> = HashMap::new();
        for &addr in order.iter().rev() {
            let block = read_node_with_backup(b, addr, &self.crypto)?;
            let mut changed = from.contains(&addr);
            let new = if block[OFF_KIND] == KIND_INTERNAL {
                let mut node = Internal::decode(&block)?;
                for slot in node.slots.iter_mut() {
                    if let Some(new) = moved.get(slot) {
                        *slot = *new;
                        changed = true;
                    }
                }
                if !changed {
                    continue;
                }
                alloc_internal_cow(b, a, &self.crypto, node)?
            } else if changed {
                alloc_leaf_cow(b, a, &self.crypto, &decode_entries(&block)?)?
            } else {
                continue;
            };
            free_node_cow(a, addr);
            moved.insert(addr, new);
        }
        if let Some(new) = moved.get(&self.root) {
            self.root = *new;
        }
        Ok(())
    }

    /// Writes the trie anew when its nodes hold little: those of the formats
    /// before v14, or what many removals left.
    pub(crate) fn pack(&mut self, b: &mut Backend, a: &mut Allocator) -> Result<()> {
        let mut nodes = Vec::new();
        Trie::visit_nodes(b, self.root, &self.crypto, &mut |addr| nodes.push(addr))?;
        if nodes.len() < 3 {
            return Ok(());
        }
        let entries = self.scan_prefix(b, b"")?;
        sorted(&entries)?;
        let held: usize = entries.iter().map(|(k, v)| LEAF_HEADER_SIZE + k.len() + v.len()).sum();
        if nodes.len() * PAYLOAD_CAP_GCM <= 4 * held + 2 * PAYLOAD_CAP_GCM {
            return Ok(());
        }
        let root = build(b, a, &self.crypto, &entries)?.write(b, a, &self.crypto)?;
        for addr in nodes {
            free_node_cow(a, addr);
        }
        self.root = root;
        Ok(())
    }

    /// Look up `key`.  Returns `Ok(None)` if absent (including when a node on the
    /// path exists as a pure internal branch with no terminal value).
    pub fn get(&self, b: &Backend, key: &[u8]) -> Result<Option<Vec<u8>>> {
        // A loop, at least one key byte per node: keys go up to MAX_KEY_LEN bytes,
        // and a recursion that deep overflows a worker thread's stack.  The key's
        // length bounds the walk, also over a cyclic node graph.
        let mut next = self.root_child();
        let mut at = 0;
        loop {
            let block = next.read(b, &self.crypto)?;
            if block[OFF_KIND] != KIND_INTERNAL {
                return find_in_leaf(&block, key);
            }
            let node = Internal::decode(&block)?;
            if node.matching(&key[at..]) < node.prefix.len() {
                return Ok(None);
            }
            at += node.prefix.len();
            if at == key.len() {
                // Key ends exactly at this node → its terminal value (or None).
                return Ok(node.term);
            }
            next = node.child(key[at]);
            if next.addr == 0 {
                return Ok(None);
            }
            at += 1;
        }
    }

    /// The root, as a child in one slot.
    fn root_child(&self) -> Child {
        Child { addr: self.root, lo: 0, hi: 0 }
    }

    /// Number of nodes on the walk [`Self::get`] takes for `key`, the root and
    /// the last node included.  For a key that is present this is the number of
    /// node pairs an overwrite of its value writes.
    #[cfg(any(test, feature = "test-hooks"))]
    pub(crate) fn depth(&self, b: &Backend, key: &[u8]) -> Result<usize> {
        let mut node_addr = self.root;
        let (mut nodes, mut at) = (0, 0);
        loop {
            let block = read_node_with_backup(b, node_addr, &self.crypto)?;
            nodes += 1;
            if block[OFF_KIND] != KIND_INTERNAL {
                return Ok(nodes);
            }
            let node = Internal::decode(&block)?;
            if node.matching(&key[at..]) < node.prefix.len() || at + node.prefix.len() == key.len() {
                return Ok(nodes);
            }
            at += node.prefix.len();
            match node.slots[key[at] as usize] {
                0 => return Ok(nodes),
                child => node_addr = child,
            }
            at += 1;
        }
    }

    /// Insert or update `key → val`, copy-on-write.  See the module docs for the
    /// CoW / crash-atomicity contract.
    pub fn put(&mut self, b: &mut Backend, a: &mut Allocator, key: &[u8], val: &[u8]) -> Result<()> {
        self.put_returning_old(b, a, key, val).map(|_| ())
    }

    /// As [`Self::put`], and return the value `key` had before (`None` if it was
    /// absent).  The old value is read on the way down; no extra node reads.
    pub fn put_returning_old(
        &mut self,
        b: &mut Backend,
        a: &mut Allocator,
        key: &[u8],
        val: &[u8],
    ) -> Result<Option<Vec<u8>>> {
        check_bounds(key, val)?;
        let mut old = None;

        // Down: the internal nodes above the change, root first.  They are on
        // the heap (`Self::get` says why this is no recursion).
        let mut path: Vec<Step> = Vec::new();
        let mut next = self.root_child();
        let mut at = 0;
        // `new` is the subtree that takes the place of the last node read;
        // `superseded` is that node (`None` for an empty slot).
        let (mut new, superseded) = loop {
            let block = next.read(b, &self.crypto)?;
            if block[OFF_KIND] != KIND_INTERNAL {
                let mut entries = decode_entries(&block)?;
                match entries.binary_search_by(|e| e.0.as_slice().cmp(key)) {
                    Ok(i) if entries[i].1 == val => return Ok(Some(val.to_vec())),
                    Ok(i) => old = Some(std::mem::replace(&mut entries[i].1, val.to_vec())),
                    Err(i) => entries.insert(i, (key.to_vec(), val.to_vec())),
                }
                if fits(&entries) {
                    break (Subtree::Leaf(alloc_leaf_cow(b, a, &self.crypto, &entries)?), Some(next.addr));
                }
                // Too many for one leaf: several in the slots it had.
                let Some(Step { addr, node, lo, hi, end }) = path.pop() else {
                    break (build(b, a, &self.crypto, &entries)?, Some(next.addr));
                };
                let node = fill(b, a, &self.crypto, node, &entries, end, lo, hi)?;
                free_node_cow(a, next.addr);
                break (Subtree::Node(node), Some(addr));
            }
            let mut node = Internal::decode(&block)?;
            let matching = node.matching(&key[at..]);
            let entry = || [(key.to_vec(), val.to_vec())];
            if matching < node.prefix.len() {
                // The key leaves within the prefix: branch there.
                let mut branch = Internal::empty();
                let mut below = node.prefix.split_off(matching);
                branch.prefix = std::mem::take(&mut node.prefix);
                let slot = below.remove(0);
                node.prefix = below;
                branch.slots[slot as usize] = alloc_internal_cow(b, a, &self.crypto, node)?;
                match key.get(at + matching) {
                    Some(&slot) => {
                        let leaf = alloc_leaf_cow(b, a, &self.crypto, &entry())?;
                        branch.set_leaf(slot as usize, slot as usize, leaf);
                    }
                    None => branch.term = Some(val.to_vec()),
                }
                break (Subtree::Node(Box::new(branch)), Some(next.addr));
            }
            at += matching;
            if at == key.len() {
                // Key ends here → set/replace this node's terminal value.
                if node.term.as_deref() == Some(val) {
                    return Ok(node.term);
                }
                old = node.term.replace(val.to_vec());
                break (Subtree::Node(Box::new(node)), Some(next.addr));
            }
            let child = node.child(key[at]);
            path.push(Step { addr: next.addr, node, lo: child.lo, hi: child.hi, end: at });
            if child.addr == 0 {
                break (Subtree::Leaf(alloc_leaf_cow(b, a, &self.crypto, &entry())?), None);
            }
            next = child;
            at += 1;
        };
        // CoW: a node is unreachable from the new root once its replacement is
        // written.  Reclaim it then, exactly once.
        if let Some(addr) = superseded {
            free_node_cow(a, addr);
        }

        // Up: rewrite the path, deepest node first.
        while let Some(Step { addr, node, lo, hi, .. }) = path.pop() {
            new = new.under(b, a, &self.crypto, node, lo, hi)?;
            free_node_cow(a, addr);
        }
        self.root = new.write(b, a, &self.crypto)?;
        Ok(old)
    }

    /// Visit every node block (primary address) of the trie, for allocator
    /// reconstruction on re-open.  Each node occupies `2 × BASE_BLOCK`.
    pub(crate) fn for_each_node_block(
        b: &Backend,
        root: BlockAddr,
        crypto: &NodeCrypto,
        f: &mut dyn FnMut(BlockAddr),
    ) -> Result<()> {
        Trie::visit_nodes(b, root, crypto, f)
    }

    fn visit_nodes(
        b: &Backend,
        root_addr: BlockAddr,
        crypto: &NodeCrypto,
        f: &mut dyn FnMut(BlockAddr),
    ) -> Result<()> {
        // C-11: a mounted/opened container is attacker-controlled input. The old
        // recursive walk overflowed the stack on a deep chain and spun forever on
        // a cyclic/DAG child graph — the exact DoS the kernel driver hardened in
        // d03764c, but the Rust reference (fsck, and via Engine::open the FUSE
        // mount + SaaS server) never got the same bounds. This is now an explicit
        // DFS: the work-stack holds one child-iterator per level, so its DEPTH is
        // bounded by TRIE_MAX_DEPTH (a deep chain is rejected, not stack-blown)
        // and no node is visited twice (a cycle/DAG is rejected, not spun on) — the frame no longer holds a 4 KiB node block either.
        if root_addr == 0 {
            return Ok(());
        }
        let mut seen: HashSet<BlockAddr> = HashSet::new();
        let mut stack: Vec<std::vec::IntoIter<Child>> = Vec::new();

        // Enter a node: emit it, and push its
        // (heap-held) non-zero children as the next level to descend.
        macro_rules! enter {
            ($child:expr) => {{
                let child: Child = $child;
                visit_once(&mut seen, child.addr)?;
                if stack.len() >= TRIE_MAX_DEPTH {
                    return Err(Error::Integrity(format!(
                        "trie depth exceeds {TRIE_MAX_DEPTH}: crafted deep chain"
                    )));
                }
                f(child.addr);
                let block = child.read(b, crypto)?;
                let kids = if block[OFF_KIND] == KIND_INTERNAL { Internal::decode(&block)?.children() } else { Vec::new() };
                stack.push(kids.into_iter());
            }};
        }

        enter!(Child { addr: root_addr, lo: 0, hi: 0 });
        while let Some(top) = stack.last_mut() {
            match top.next() {
                Some(child) => enter!(child),
                None => {
                    stack.pop();
                }
            }
        }
        Ok(())
    }

    /// Remove `key`, copy-on-write.  Returns `Ok(true)` if the key existed and was
    /// removed, `Ok(false)` if it was absent (root unchanged).  Empty subtrees
    /// produced by the removal are pruned so `scan_prefix` stays exact.
    pub fn remove(&mut self, b: &mut Backend, a: &mut Allocator, key: &[u8]) -> Result<bool> {
        Ok(self.remove_returning_old(b, a, key)?.is_some())
    }

    /// As [`Self::remove`], and return the removed value (`None` if `key` was
    /// absent and nothing changed).
    pub fn remove_returning_old(
        &mut self,
        b: &mut Backend,
        a: &mut Allocator,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>> {
        // Down, as in `Self::put_returning_old`.  An absent key returns before
        // anything is written or reclaimed.
        let mut path: Vec<Step> = Vec::new();
        let mut next = self.root_child();
        let mut at = 0;
        let (old, mut new) = loop {
            let block = next.read(b, &self.crypto)?;
            if block[OFF_KIND] != KIND_INTERNAL {
                let mut entries = decode_entries(&block)?;
                let Ok(i) = entries.binary_search_by(|e| e.0.as_slice().cmp(key)) else {
                    return Ok(None);
                };
                let (_, old) = entries.remove(i);
                if let Some(above) = path.last_mut().filter(|_| !entries.is_empty() && leaf_len(&entries) < SMALL_LEAF) {
                    self.take_neighbours(b, a, above, &mut entries)?;
                }
                if entries.is_empty() {
                    break (old, Subtree::Empty);
                }
                break (old, Subtree::Leaf(alloc_leaf_cow(b, a, &self.crypto, &entries)?));
            }
            let mut node = Internal::decode(&block)?;
            if node.matching(&key[at..]) < node.prefix.len() {
                return Ok(None);
            }
            at += node.prefix.len();
            if at == key.len() {
                let Some(term) = node.term.take() else {
                    return Ok(None);
                };
                break (term, self.after_remove(b, a, node, key)?);
            }
            let child = node.child(key[at]);
            if child.addr == 0 {
                return Ok(None);
            }
            path.push(Step { addr: next.addr, node, lo: child.lo, hi: child.hi, end: at });
            next = child;
            at += 1;
        };
        // Rewritten or pruned → superseded; every node on the path is reclaimed
        // (if batch-local) exactly once.
        free_node_cow(a, next.addr);

        // Up: rewrite the path, deepest node first.
        while let Some(Step { addr, mut node, lo, hi, end }) = path.pop() {
            new = match new {
                Subtree::Empty => {
                    node.slots[lo..=hi].fill(0);
                    self.after_remove(b, a, node, &key[..end])?
                }
                Subtree::Leaf(leaf) if node.term.is_some() => {
                    node.slots[lo..=hi].fill(0);
                    node.set_leaf(lo, hi, leaf);
                    self.after_remove(b, a, node, &key[..end])?
                }
                new => new.under(b, a, &self.crypto, node, lo, hi)?,
            };
            free_node_cow(a, addr);
        }
        self.root = match new {
            // Nothing is left: a fresh empty internal root.
            Subtree::Empty => alloc_internal_cow(b, a, &self.crypto, Internal::empty())?,
            new => new.write(b, a, &self.crypto)?,
        };
        Ok(Some(old))
    }

    /// Adds to `entries`, a small leaf in the slots of `above`, those of the
    /// leaves beside it as far as there is room, and their slots.
    fn take_neighbours(&self, b: &Backend, a: &mut Allocator, above: &mut Step, entries: &mut Vec<Entry>) -> Result<()> {
        let children = above.node.children();
        let own = children.iter().position(|c| c.lo == above.lo).expect("the way goes over this child");
        for other in [children.get(own + 1), own.checked_sub(1).map(|i| &children[i])].into_iter().flatten() {
            let block = other.read(b, &self.crypto)?;
            if block[OFF_KIND] == KIND_INTERNAL {
                continue;
            }
            let theirs = decode_entries(&block)?;
            let both = if other.lo > above.lo { [&entries[..], &theirs].concat() } else { [&theirs[..], entries].concat() };
            sorted(&both)?;
            // Some room stays: the next puts do not split it again.
            if leaf_len(&both) > PAYLOAD_CAP_GCM / 4 * 3 {
                continue;
            }
            *entries = both;
            above.lo = above.lo.min(other.lo);
            above.hi = above.hi.max(other.hi);
            free_node_cow(a, other.addr);
        }
        Ok(())
    }

    /// `node` after its terminal value or a child is gone: nothing, a leaf, its
    /// last child in its place, or the node itself.  `key` are the key bytes up
    /// to its slots.
    fn after_remove(&self, b: &mut Backend, a: &mut Allocator, node: Internal, key: &[u8]) -> Result<Subtree> {
        let children = node.children();
        let (child, mut entries) = match (&children[..], &node.term) {
            ([], None) => return Ok(Subtree::Empty),
            ([], Some(_)) => (None, Vec::new()),
            ([child], term) => {
                let block = child.read(b, &self.crypto)?;
                if block[OFF_KIND] != KIND_INTERNAL {
                    if term.is_none() {
                        // A leaf holds its whole keys.
                        return Ok(Subtree::Leaf(child.addr));
                    }
                    (Some(child.addr), decode_entries(&block)?)
                } else if term.is_some() {
                    return Ok(Subtree::Node(Box::new(node)));
                } else {
                    return Ok(Subtree::Node(match Box::new(Internal::decode(&block)?).joined(&node, child.lo as u8) {
                        Ok(joined) => {
                            free_node_cow(a, child.addr);
                            joined
                        }
                        Err(_) => Box::new(node),
                    }));
                }
            }
            _ => return Ok(Subtree::Node(Box::new(node))),
        };
        // The value of the node and a leaf: one leaf when both fit.
        entries.insert(0, (key.to_vec(), node.term.clone().expect("only a node with a value gets here")));
        sorted(&entries)?;
        if !fits(&entries) {
            return Ok(Subtree::Node(Box::new(node)));
        }
        let leaf = alloc_leaf_cow(b, a, &self.crypto, &entries)?;
        if let Some(addr) = child {
            free_node_cow(a, addr);
        }
        Ok(Subtree::Leaf(leaf))
    }

    /// Traverse all entries whose raw key starts with `prefix`, returning results
    /// **sorted by key**.  Walks the prefix bytes first, then DFS over slots
    /// 0→255 (terminal value emitted before children at each node), so the order
    /// is lexicographic on the raw key.  Re-keying `KeyCatalog` on raw path bytes
    /// makes this a true path-prefix `ls` enumerator.
    pub fn scan_prefix(&self, b: &Backend, prefix: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let mut out = Vec::new();
        self.scan_at(b, self.root, prefix, &mut out)?;
        Ok(out)
    }

    fn scan_at(
        &self,
        b: &Backend,
        root_addr: BlockAddr,
        prefix: &[u8],
        out: &mut Vec<(Vec<u8>, Vec<u8>)>,
    ) -> Result<()> {
        // C-11: iterative for the same reason as visit_nodes — a legitimate key
        // may be up to MAX_KEY_LEN deep, so the depth cap cannot be small, and a
        // recursion that deep overflows a worker-thread stack even on a
        // well-formed container. An explicit work-stack keeps the pre-order
        // ordering (a node's terminal value before its children, children in
        // ascending byte order) and shares one `key_so_far` buffer, so its memory
        // is O(depth) and a set of the visited addresses, which ends the walk of
        // a cyclic/DAG graph.
        enum Work {
            // Enter a node; `byte` (if any) is appended to key_so_far first.
            Enter { child: Child, byte: Option<u8> },
            // The subtree is done: take its bytes off key_so_far.
            Pop(usize),
        }
        let mut key_so_far: Vec<u8> = Vec::new();
        let mut seen: HashSet<BlockAddr> = HashSet::new();
        let mut stack: Vec<Work> = vec![Work::Enter { child: Child { addr: root_addr, lo: 0, hi: 0 }, byte: None }];

        while let Some(work) = stack.pop() {
            let (child, byte) = match work {
                Work::Pop(n) => {
                    key_so_far.truncate(key_so_far.len() - n);
                    continue;
                }
                Work::Enter { child, byte } => (child, byte),
            };

            visit_once(&mut seen, child.addr)?;
            let start = key_so_far.len();
            key_so_far.extend(byte);

            // Read + decode in a scope so the 4 KiB block never lives across the
            // loop body's later work.
            let node = {
                let block = child.read(b, &self.crypto)?;
                if block[OFF_KIND] != KIND_INTERNAL {
                    out.extend(decode_entries(&block)?.into_iter().filter(|(key, _)| key.starts_with(prefix)));
                    key_so_far.truncate(start);
                    continue;
                }
                Internal::decode(&block)?
            };
            key_so_far.extend_from_slice(&node.prefix);
            stack.push(Work::Pop(key_so_far.len() - start));
            let depth = key_so_far.len();
            if depth > TRIE_MAX_DEPTH {
                return Err(Error::Integrity(format!(
                    "trie depth exceeds {TRIE_MAX_DEPTH}: crafted deep chain"
                )));
            }
            if depth < prefix.len() {
                // Still matching the prefix: descend only the matching child.
                let slot = prefix[depth];
                let child = node.child(slot);
                if prefix.starts_with(&key_so_far) && child.addr != 0 {
                    stack.push(Work::Enter { child, byte: Some(slot) });
                }
                continue;
            }
            if !key_so_far.starts_with(prefix) {
                continue;
            }
            // Prefix exhausted: emit this node's terminal value before its
            // children so a prefix key sorts before its descendants.
            let children = node.children();
            if let Some(v) = node.term {
                out.push((key_so_far.clone(), v));
            }
            // Push children in REVERSE so the LIFO stack pops them ascending.
            for child in children.into_iter().rev() {
                stack.push(Work::Enter { child, byte: Some(child.lo as u8) });
            }
        }
        Ok(())
    }
}

// ── KeyCatalog ────────────────────────────────────────────────────────────────

/// Maps **raw path bytes → full 16-byte UUID**.
///
/// Re-keyed off `hash128(path)` onto the raw path so that:
/// - `scan_prefix(path_prefix)` enumerates every unit under a directory
///   (path-prefix listing — `ls /foo/`), and
/// - `get_path` returns the **full** UUID directly, making `path → uuid` exact
///   and O(depth) with no handle and no collision.
///
/// # Change tracking
///
/// Every binding this catalog creates or drops is remembered as a
/// `(uuid, path)` pair until [`Self::take_touched`]: `put_path` records the new
/// binding and, when it replaces one, the old uuid; `remove_path` records the
/// removed binding.  The engine moves these pairs into the persistent change
/// set on publish, so a commit learns every path change since the last commit
/// without scanning the catalog.  The trie is private: a mutation that bypassed
/// the tracking would make such a commit miss a change.
pub struct KeyCatalog {
    trie: Trie,
    touched: Vec<(Uuid, Vec<u8>)>,
    /// uuid → paths of the whole catalog: built by the first
    /// [`Self::paths_of`], kept up to date by `put_path` and `remove_path`,
    /// `None` until then and after [`Self::rewind`].
    by_uuid: Mutex<Option<HashMap<Uuid, BTreeSet<Vec<u8>>>>>,
}

impl KeyCatalog {
    /// Create a new, empty KeyCatalog.
    pub fn create(
        b: &mut Backend,
        a: &mut Allocator,
        cipher: crate::crypto::CipherSuiteId,
        container_key: &[u8; 32],
    ) -> Result<Self> {
        Ok(KeyCatalog { trie: Trie::create(b, a, cipher, container_key)?, touched: Vec::new(), by_uuid: Mutex::new(None) })
    }

    /// Reconstruct from a persisted root address.
    pub fn open(
        root: BlockAddr,
        cipher: crate::crypto::CipherSuiteId,
        container_key: &[u8; 32],
    ) -> Self {
        KeyCatalog { trie: Trie::open(root, cipher, container_key), touched: Vec::new(), by_uuid: Mutex::new(None) }
    }

    /// The underlying trie (read access).
    pub fn trie(&self) -> &Trie {
        &self.trie
    }

    /// Resolve a path to its full UUID (or `None`).
    pub fn get_path(&self, b: &Backend, path: &[u8]) -> Result<Option<Uuid>> {
        match self.trie.get(b, path)? {
            Some(v) => Ok(Some(uuid_value(&v)?)),
            None => Ok(None),
        }
    }

    /// Insert or update a `path → uuid` mapping (copy-on-write).
    pub fn put_path(
        &mut self,
        b: &mut Backend,
        a: &mut Allocator,
        path: &[u8],
        uuid: &Uuid,
    ) -> Result<()> {
        let old = self.trie.put_returning_old(b, a, path, uuid)?;
        if let Some(index) = self.by_uuid.get_mut().unwrap() {
            if let Some(prev) = old.as_deref().and_then(|v| uuid_value(v).ok()) {
                drop_path(index, &prev, path);
            }
            index.entry(*uuid).or_default().insert(path.to_vec());
        }
        match old {
            Some(v) if v.as_slice() == uuid.as_slice() => {} // unchanged binding
            Some(v) => {
                // A malformed old value cannot name a uuid; the new binding is
                // still recorded.
                if let Ok(prev) = uuid_value(&v) {
                    self.touched.push((prev, path.to_vec()));
                }
                self.touched.push((*uuid, path.to_vec()));
            }
            None => self.touched.push((*uuid, path.to_vec())),
        }
        Ok(())
    }

    /// Remove a `path` mapping (copy-on-write).  Returns whether it existed.
    pub fn remove_path(&mut self, b: &mut Backend, a: &mut Allocator, path: &[u8]) -> Result<bool> {
        match self.trie.remove_returning_old(b, a, path)? {
            Some(v) => {
                if let Ok(prev) = uuid_value(&v) {
                    if let Some(index) = self.by_uuid.get_mut().unwrap() {
                        drop_path(index, &prev, path);
                    }
                    self.touched.push((prev, path.to_vec()));
                }
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// Enumerate paths under `prefix`, sorted, returning `(path, uuid)` pairs.
    pub fn scan_paths(&self, b: &Backend, prefix: &[u8]) -> Result<Vec<(Vec<u8>, Uuid)>> {
        let mut out = Vec::new();
        for (k, v) in self.trie.scan_prefix(b, prefix)? {
            if v.len() != 16 {
                return Err(Error::Integrity(
                    "KeyCatalog value is not a 16-byte uuid".into(),
                ));
            }
            let mut uuid = [0u8; 16];
            uuid.copy_from_slice(&v);
            out.push((k, uuid));
        }
        Ok(out)
    }

    /// The paths of `uuid`, sorted.  The first call reads the whole catalog,
    /// later ones only the index it leaves.  Before, every call was a scan,
    /// and a sync that imported n units into n paths read n² entries.
    pub fn paths_of(&self, b: &Backend, uuid: &Uuid) -> Result<Vec<Vec<u8>>> {
        let mut index = self.by_uuid.lock().unwrap();
        if index.is_none() {
            let mut built: HashMap<Uuid, BTreeSet<Vec<u8>>> = HashMap::new();
            for (path, u) in self.scan_paths(b, &[])? {
                built.entry(u).or_default().insert(path);
            }
            *index = Some(built);
        }
        Ok(index.as_ref().and_then(|i| i.get(uuid)).map(|p| p.iter().cloned().collect()).unwrap_or_default())
    }

    /// The root block address (persist into `ContainerHeader.roots.key_root`).
    pub fn root(&self) -> BlockAddr {
        self.trie.root()
    }

    /// `(uuid, path)` bindings created or dropped since the last
    /// [`Self::take_touched`], in call order (may repeat).
    pub fn touched(&self) -> &[(Uuid, Vec<u8>)] {
        &self.touched
    }

    /// Hand over and clear the recorded bindings.
    pub fn take_touched(&mut self) -> Vec<(Uuid, Vec<u8>)> {
        std::mem::take(&mut self.touched)
    }

    /// Return to an earlier root of this session (a failed operation inside
    /// a batch).  The nodes of that root must still be allocated; the
    /// touched list keeps its entries (a superset only adds change entries).
    pub fn rewind(&mut self, root: BlockAddr) {
        if self.trie.root != root {
            *self.by_uuid.get_mut().unwrap() = None;
        }
        self.trie.root = root;
    }

    /// See [`Trie::compact`].
    pub(crate) fn compact(&mut self, b: &mut Backend, a: &mut Allocator, from: &Range<u64>) -> Result<()> {
        self.trie.compact(b, a, from)
    }

    /// See [`Trie::pack`].
    pub(crate) fn pack(&mut self, b: &mut Backend, a: &mut Allocator) -> Result<()> {
        self.trie.pack(b, a)
    }
}

/// Take `path` from the paths of `uuid` in the index of a [`KeyCatalog`].
fn drop_path(index: &mut HashMap<Uuid, BTreeSet<Vec<u8>>>, uuid: &Uuid, path: &[u8]) {
    if let Some(paths) = index.get_mut(uuid) {
        paths.remove(path);
        if paths.is_empty() {
            index.remove(uuid);
        }
    }
}

/// Decode a 16-byte uuid value of the key catalog.
fn uuid_value(v: &[u8]) -> Result<Uuid> {
    if v.len() != 16 {
        return Err(Error::Integrity(format!(
            "KeyCatalog value for path is not a 16-byte uuid ({} bytes)",
            v.len()
        )));
    }
    let mut uuid = [0u8; 16];
    uuid.copy_from_slice(v);
    Ok(uuid)
}

// ── IdCatalog ────────────────────────────────────────────────────────────────

/// Maps `uuid (16B) → RecordAddr (8B)` via the same generalized trie.
///
/// The trie key is the raw 16-byte UUID; the value is the 8-byte little-endian
/// block address of the unit record.
///
/// Every uuid whose record address changes is remembered until
/// [`Self::take_touched`] (see [`KeyCatalog`], change tracking).
pub struct IdCatalog {
    trie: Trie,
    touched: std::collections::BTreeSet<Uuid>,
}

impl IdCatalog {
    /// Create a new, empty IdCatalog.
    pub fn create(
        b: &mut Backend,
        a: &mut Allocator,
        cipher: crate::crypto::CipherSuiteId,
        container_key: &[u8; 32],
    ) -> Result<Self> {
        Ok(IdCatalog { trie: Trie::create(b, a, cipher, container_key)?, touched: Default::default() })
    }

    /// Reconstruct from a persisted root address.
    pub fn open(
        root: BlockAddr,
        cipher: crate::crypto::CipherSuiteId,
        container_key: &[u8; 32],
    ) -> Self {
        IdCatalog { trie: Trie::open(root, cipher, container_key), touched: Default::default() }
    }

    /// The underlying trie (read access).
    pub fn trie(&self) -> &Trie {
        &self.trie
    }

    /// Look up a UUID: returns the RecordAddr or `None`.
    pub fn get_uuid(&self, b: &Backend, uuid: &Uuid) -> Result<Option<u64>> {
        match self.trie.get(b, uuid)? {
            Some(v) => {
                if v.len() != 8 {
                    return Err(Error::Integrity(format!(
                        "IdCatalog value is not an 8-byte addr ({} bytes)",
                        v.len()
                    )));
                }
                Ok(Some(u64::from_le_bytes(v.try_into().unwrap())))
            }
            None => Ok(None),
        }
    }

    /// Insert or update a `uuid → record_addr` mapping (copy-on-write).
    pub fn put_uuid(
        &mut self,
        b: &mut Backend,
        a: &mut Allocator,
        uuid: &Uuid,
        record_addr: u64,
    ) -> Result<()> {
        let addr = record_addr.to_le_bytes();
        let old = self.trie.put_returning_old(b, a, uuid, &addr)?;
        if old.as_deref() != Some(&addr[..]) {
            self.touched.insert(*uuid);
        }
        Ok(())
    }

    /// Remove the mapping of `uuid` (copy-on-write).  Returns whether it existed.
    pub(crate) fn remove_uuid(&mut self, b: &mut Backend, a: &mut Allocator, uuid: &Uuid) -> Result<bool> {
        let old = self.trie.remove_returning_old(b, a, uuid)?;
        if old.is_some() {
            self.touched.insert(*uuid);
        }
        Ok(old.is_some())
    }

    /// Enumerate every `(uuid, record_addr)` (used for allocator rebuild).
    pub fn scan_all(&self, b: &Backend) -> Result<Vec<(Uuid, u64)>> {
        let mut out = Vec::new();
        for (k, v) in self.trie.scan_prefix(b, &[])? {
            if k.len() != 16 || v.len() != 8 {
                return Err(Error::Integrity("IdCatalog entry has wrong widths".into()));
            }
            let mut uuid = [0u8; 16];
            uuid.copy_from_slice(&k);
            out.push((uuid, u64::from_le_bytes(v.try_into().unwrap())));
        }
        Ok(out)
    }

    /// The root block address (persist into `ContainerHeader.roots.id_root`).
    pub fn root(&self) -> BlockAddr {
        self.trie.root()
    }

    /// Uuids whose record address changed since the last [`Self::take_touched`].
    pub fn touched(&self) -> &std::collections::BTreeSet<Uuid> {
        &self.touched
    }

    /// Hand over and clear the recorded uuids.
    pub fn take_touched(&mut self) -> std::collections::BTreeSet<Uuid> {
        std::mem::take(&mut self.touched)
    }

    /// Return to an earlier root of this session, see [`KeyCatalog::rewind`].
    pub fn rewind(&mut self, root: BlockAddr) {
        self.trie.root = root;
    }

    /// See [`Trie::compact`].
    pub(crate) fn compact(&mut self, b: &mut Backend, a: &mut Allocator, from: &Range<u64>) -> Result<()> {
        self.trie.compact(b, a, from)
    }

    /// See [`Trie::pack`].
    pub(crate) fn pack(&mut self, b: &mut Backend, a: &mut Allocator) -> Result<()> {
        self.trie.pack(b, a)
    }
}

// ── Unit tests ────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;

    /// Test key used for all inline unit tests.
    const TEST_KEY: [u8; 32] = [0u8; 32];

    // ── new_uuid ──────────────────────────────────────────────────────────────

    #[test]
    fn new_uuid_distinct() {
        let a = new_uuid();
        let b = new_uuid();
        let c = new_uuid();
        assert_ne!(a, b);
        assert_ne!(b, c);
        assert_ne!(a, c);
    }

    #[test]
    fn new_uuid_nonzero() {
        assert_ne!(new_uuid(), [0u8; 16]);
    }

    // ── hash128 ───────────────────────────────────────────────────────────────

    #[test]
    fn hash128_deterministic() {
        assert_eq!(hash128(b"hello"), hash128(b"hello"));
    }

    #[test]
    fn hash128_distinct_for_distinct_keys() {
        assert_ne!(hash128(b"foo"), hash128(b"bar"));
    }

    // ── Node CRC ─────────────────────────────────────────────────────────────

    #[test]
    fn node_crc_detects_corruption() {
        let mut block = [0u8; NODE_BLOCK_SIZE];
        block[..4].copy_from_slice(&NODE_MAGIC);
        block[OFF_KIND] = KIND_INTERNAL;
        let crc = node_crc(&block);
        block[OFF_CRC..OFF_CRC + 4].copy_from_slice(&crc.to_le_bytes());
        assert!(validate_node_block(&block).is_ok());
        block[OFF_PAYLOAD + 10] ^= 0xFF;
        assert!(validate_node_block(&block).is_err());
    }

    // ── Trie with a real Backend ────────────────────────────────────────────────

    fn make_backend_and_alloc() -> (tempfile::TempDir, Backend, Allocator) {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("test.sfs");
        let b = Backend::create(&path, 512 * BASE_BLOCK as u64).expect("backend create");
        let a = Allocator::new(&b);
        (dir, b, a)
    }

    fn v(n: u64) -> Vec<u8> {
        n.to_le_bytes().to_vec()
    }

    /// C-11: a hostile container may present a trie node whose child loops back
    /// on itself. The recursive walk used to spin / stack-overflow (fsck crashed
    /// on the sfs_evil `cycle` image). Both the frontier walk (`visit_nodes`) and
    /// the readdir scan (`scan_prefix`) must now reject it fail-closed with an
    /// `Integrity` error — and, crucially, RETURN rather than overflow the stack.
    #[test]
    fn hostile_cyclic_node_is_rejected_not_spun() {
        let (_dir, mut b, mut a) = make_backend_and_alloc();
        let crypto = NodeCrypto::new(crate::crypto::CIPHER_NONE, &TEST_KEY);

        // Reserve a node PAIR (primary + backup) and write an internal node whose
        // child['/'] and child[0] both point back at its own primary address.
        let self_addr = a
            .alloc_aligned(&mut b, NODE_ALLOC_SIZE, Region::CatalogHead)
            .expect("alloc")
            .addr;
        let mut node = Internal::empty();
        node.slots[b'/' as usize] = self_addr;
        node.slots[0] = self_addr;
        write_node_with_backup(&mut b, self_addr, &crypto, KIND_INTERNAL, &node.encode())
            .expect("write cyclic node");

        // Frontier walk: must terminate with Integrity, not spin/overflow.
        let mut count = 0u64;
        let walk = Trie::for_each_node_block(&b, self_addr, &crypto, &mut |_| count += 1);
        assert!(
            matches!(walk, Err(Error::Integrity(_))),
            "cyclic frontier walk must fail closed, got {walk:?} after {count} visits"
        );

        // Readdir scan over the same cyclic root: same fail-closed guarantee.
        let kc = KeyCatalog::open(self_addr, crate::crypto::CIPHER_NONE, &TEST_KEY);
        let scan = kc.scan_paths(&b, b"/");
        assert!(
            matches!(scan, Err(Error::Integrity(_))),
            "cyclic scan must fail closed, got {scan:?}"
        );
    }

    /// Two keys with a long common prefix give a chain of one node per
    /// byte.  Lookup, insert, overwrite and removal of such keys run on a small
    /// stack; the recursive walk held a 4 KiB block per level.
    #[test]
    fn long_common_prefix_needs_no_deep_stack() {
        std::thread::Builder::new()
            .stack_size(256 << 10)
            .spawn(|| {
                let (_dir, mut b, mut a) = make_backend_and_alloc();
                let mut t = Trie::create(&mut b, &mut a, crate::crypto::CIPHER_NONE, &TEST_KEY).unwrap();
                let empty_root_scan = t.scan_prefix(&b, b"").unwrap();
                assert!(empty_root_scan.is_empty());
                let long = |last: u8| {
                    let mut k = vec![b'p'; 1000];
                    k.push(last);
                    k
                };
                assert_eq!(t.put_returning_old(&mut b, &mut a, &long(b'a'), &v(1)).unwrap(), None);
                assert_eq!(t.put_returning_old(&mut b, &mut a, &long(b'b'), &v(2)).unwrap(), None);
                assert_eq!(t.put_returning_old(&mut b, &mut a, &long(b'b'), &v(3)).unwrap(), Some(v(2)));
                // Ends at an internal node of the chain.
                let short = vec![b'p'; 500];
                assert_eq!(t.get(&b, &short).unwrap(), None);
                assert_eq!(t.put_returning_old(&mut b, &mut a, &short, &v(4)).unwrap(), None);
                assert_eq!(t.get(&b, &long(b'a')).unwrap(), Some(v(1)));
                assert_eq!(t.get(&b, &long(b'b')).unwrap(), Some(v(3)));
                assert_eq!(t.get(&b, &short).unwrap(), Some(v(4)));

                let root = t.root();
                assert_eq!(t.remove_returning_old(&mut b, &mut a, &long(b'c')).unwrap(), None);
                assert_eq!(t.root(), root, "an absent key changes nothing");
                assert_eq!(t.remove_returning_old(&mut b, &mut a, &long(b'b')).unwrap(), Some(v(3)));
                assert_eq!(t.remove_returning_old(&mut b, &mut a, &short).unwrap(), Some(v(4)));
                assert_eq!(t.scan_prefix(&b, b"").unwrap(), vec![(long(b'a'), v(1))]);
                assert_eq!(t.remove_returning_old(&mut b, &mut a, &long(b'a')).unwrap(), Some(v(1)));
                assert!(t.scan_prefix(&b, b"").unwrap().is_empty());
            })
            .expect("spawn")
            .join()
            .expect("the walk stays on a small stack");
    }

    #[test]
    fn trie_put_get_roundtrip_16byte_key() {
        // IdCatalog regression: 16-byte keys are now just one key length.
        let (_dir, mut b, mut a) = make_backend_and_alloc();
        let mut trie = Trie::create(&mut b, &mut a, crate::crypto::CIPHER_NONE, &TEST_KEY).expect("create");
        let key: [u8; 16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
        trie.put(&mut b, &mut a, &key, &v(42)).expect("put");
        assert_eq!(trie.get(&b, &key).expect("get"), Some(v(42)));
    }

    #[test]
    fn trie_get_missing_returns_none() {
        let (_dir, mut b, mut a) = make_backend_and_alloc();
        let trie = Trie::create(&mut b, &mut a, crate::crypto::CIPHER_NONE, &TEST_KEY).expect("create");
        assert_eq!(trie.get(&b, &[0xAAu8; 16]).expect("get"), None);
    }

    #[test]
    fn trie_overwrite_updates_value() {
        let (_dir, mut b, mut a) = make_backend_and_alloc();
        let mut trie = Trie::create(&mut b, &mut a, crate::crypto::CIPHER_NONE, &TEST_KEY).expect("create");
        let key = [0x01u8; 16];
        trie.put(&mut b, &mut a, &key, &v(100)).expect("put 1");
        trie.put(&mut b, &mut a, &key, &v(200)).expect("put 2");
        assert_eq!(trie.get(&b, &key).expect("get"), Some(v(200)));
    }

    #[test]
    fn trie_variable_length_keys() {
        let (_dir, mut b, mut a) = make_backend_and_alloc();
        let mut trie = Trie::create(&mut b, &mut a, crate::crypto::CIPHER_NONE, &TEST_KEY).expect("create");
        trie.put(&mut b, &mut a, b"a", &v(1)).expect("a");
        trie.put(&mut b, &mut a, b"ab", &v(2)).expect("ab");
        trie.put(&mut b, &mut a, b"abc", &v(3)).expect("abc");
        trie.put(&mut b, &mut a, b"xyz", &v(9)).expect("xyz");
        assert_eq!(trie.get(&b, b"a").expect("g"), Some(v(1)));
        assert_eq!(trie.get(&b, b"ab").expect("g"), Some(v(2)));
        assert_eq!(trie.get(&b, b"abc").expect("g"), Some(v(3)));
        assert_eq!(trie.get(&b, b"xyz").expect("g"), Some(v(9)));
        assert_eq!(trie.get(&b, b"abcd").expect("g"), None);
        assert_eq!(trie.get(&b, b"x").expect("g"), None);
    }

    #[test]
    fn trie_prefix_key_case() {
        // "/foo" and "/foo/bar" coexist; get("/foo") returns ITS value.
        let (_dir, mut b, mut a) = make_backend_and_alloc();
        let mut trie = Trie::create(&mut b, &mut a, crate::crypto::CIPHER_NONE, &TEST_KEY).expect("create");
        trie.put(&mut b, &mut a, b"/foo", &v(10)).expect("foo");
        trie.put(&mut b, &mut a, b"/foo/bar", &v(20)).expect("foobar");
        assert_eq!(trie.get(&b, b"/foo").expect("g"), Some(v(10)));
        assert_eq!(trie.get(&b, b"/foo/bar").expect("g"), Some(v(20)));

        // Insert order reversed must give the same result.
        let mut t2 = Trie::create(&mut b, &mut a, crate::crypto::CIPHER_NONE, &TEST_KEY).expect("create2");
        t2.put(&mut b, &mut a, b"/foo/bar", &v(20)).expect("foobar");
        t2.put(&mut b, &mut a, b"/foo", &v(10)).expect("foo");
        assert_eq!(t2.get(&b, b"/foo").expect("g"), Some(v(10)));
        assert_eq!(t2.get(&b, b"/foo/bar").expect("g"), Some(v(20)));
    }

    #[test]
    fn trie_non_terminal_internal_get_is_none() {
        // "/foo/bar" exists but "/foo" was never inserted → get("/foo") is None
        // even though an internal node exists on that path.
        let (_dir, mut b, mut a) = make_backend_and_alloc();
        let mut trie = Trie::create(&mut b, &mut a, crate::crypto::CIPHER_NONE, &TEST_KEY).expect("create");
        trie.put(&mut b, &mut a, b"/foo/bar", &v(20)).expect("foobar");
        trie.put(&mut b, &mut a, b"/foo/baz", &v(21)).expect("foobaz");
        assert_eq!(trie.get(&b, b"/foo").expect("g"), None);
        assert_eq!(trie.get(&b, b"/foo/").expect("g"), None);
    }

    #[test]
    fn trie_scan_prefix_key_semantics() {
        // scan_prefix("/foo") returns both "/foo" and "/foo/bar";
        // scan_prefix("/foo/") returns only the descendant.
        let (_dir, mut b, mut a) = make_backend_and_alloc();
        let mut trie = Trie::create(&mut b, &mut a, crate::crypto::CIPHER_NONE, &TEST_KEY).expect("create");
        trie.put(&mut b, &mut a, b"/foo", &v(10)).expect("foo");
        trie.put(&mut b, &mut a, b"/foo/bar", &v(20)).expect("foobar");

        let under_foo = trie.scan_prefix(&b, b"/foo").expect("scan");
        let keys: Vec<Vec<u8>> = under_foo.iter().map(|(k, _)| k.clone()).collect();
        assert_eq!(keys, vec![b"/foo".to_vec(), b"/foo/bar".to_vec()]);

        let under_slash = trie.scan_prefix(&b, b"/foo/").expect("scan");
        let keys2: Vec<Vec<u8>> = under_slash.iter().map(|(k, _)| k.clone()).collect();
        assert_eq!(keys2, vec![b"/foo/bar".to_vec()]);
    }

    #[test]
    fn trie_overwrite_is_copy_on_write_old_root_unchanged() {
        let (_dir, mut b, mut a) = make_backend_and_alloc();
        let mut trie = Trie::create(&mut b, &mut a, crate::crypto::CIPHER_NONE, &TEST_KEY).expect("create");
        let key = [0x07u8; 16];
        trie.put(&mut b, &mut a, &key, &v(100)).expect("put 1");
        let old_root = trie.root();
        trie.put(&mut b, &mut a, &key, &v(200)).expect("put 2");
        assert_ne!(trie.root(), old_root, "overwrite must produce a new root");
        assert_eq!(trie.get(&b, &key).expect("new"), Some(v(200)));
        let old = Trie::open(old_root, crate::crypto::CIPHER_NONE, &TEST_KEY);
        assert_eq!(old.get(&b, &key).expect("old"), Some(v(100)));
    }

    #[test]
    fn trie_insert_is_copy_on_write() {
        let (_dir, mut b, mut a) = make_backend_and_alloc();
        let mut trie = Trie::create(&mut b, &mut a, crate::crypto::CIPHER_NONE, &TEST_KEY).expect("create");
        let k1 = hash128(b"alpha");
        let k2 = hash128(b"beta");
        trie.put(&mut b, &mut a, &k1, &v(1)).expect("k1");
        let root_after_k1 = trie.root();
        trie.put(&mut b, &mut a, &k2, &v(2)).expect("k2");
        assert_ne!(trie.root(), root_after_k1);
        let old = Trie::open(root_after_k1, crate::crypto::CIPHER_NONE, &TEST_KEY);
        assert_eq!(old.get(&b, &k1).expect("old k1"), Some(v(1)));
        assert_eq!(old.get(&b, &k2).expect("old k2"), None);
        assert_eq!(trie.get(&b, &k1).expect("new k1"), Some(v(1)));
        assert_eq!(trie.get(&b, &k2).expect("new k2"), Some(v(2)));
    }

    #[test]
    fn trie_remove() {
        let (_dir, mut b, mut a) = make_backend_and_alloc();
        let mut trie = Trie::create(&mut b, &mut a, crate::crypto::CIPHER_NONE, &TEST_KEY).expect("create");
        trie.put(&mut b, &mut a, b"/a", &v(1)).expect("a");
        trie.put(&mut b, &mut a, b"/b", &v(2)).expect("b");
        assert!(trie.remove(&mut b, &mut a, b"/a").expect("rm a"));
        assert_eq!(trie.get(&b, b"/a").expect("g a"), None);
        assert_eq!(trie.get(&b, b"/b").expect("g b"), Some(v(2)));
        assert!(!trie.remove(&mut b, &mut a, b"/a").expect("rm a again"));
    }

    #[test]
    fn trie_remove_prefix_key_keeps_descendant() {
        let (_dir, mut b, mut a) = make_backend_and_alloc();
        let mut trie = Trie::create(&mut b, &mut a, crate::crypto::CIPHER_NONE, &TEST_KEY).expect("create");
        trie.put(&mut b, &mut a, b"/foo", &v(10)).expect("foo");
        trie.put(&mut b, &mut a, b"/foo/bar", &v(20)).expect("foobar");
        assert!(trie.remove(&mut b, &mut a, b"/foo").expect("rm foo"));
        assert_eq!(trie.get(&b, b"/foo").expect("g"), None);
        assert_eq!(trie.get(&b, b"/foo/bar").expect("g"), Some(v(20)));
    }

    /// The nodes the formats before v14 wrote: one per key byte.  `keys` sorted.
    fn write_old_nodes(b: &mut Backend, a: &mut Allocator, c: &NodeCrypto, keys: &[(Vec<u8>, Vec<u8>)], at: usize) -> BlockAddr {
        if let ([(key, val)], true) = (keys, at > 0) {
            return alloc_leaf_cow(b, a, c, &[(key.clone(), val.clone())]).unwrap();
        }
        let mut node = Internal::empty();
        let mut rest = keys;
        if let Some((key, val)) = rest.first().filter(|(k, _)| k.len() == at) {
            assert_eq!(key.len(), at);
            node.term = Some(val.clone());
            rest = &rest[1..];
        }
        while let Some((first, _)) = rest.first() {
            let slot = first[at];
            let n = rest.iter().take_while(|(k, _)| k[at] == slot).count();
            node.slots[slot as usize] = write_old_nodes(b, a, c, &rest[..n], at + 1);
            rest = &rest[n..];
        }
        assert_eq!(node.encode().len(), INTERNAL_PAYLOAD_SIZE);
        alloc_internal_cow(b, a, c, node).unwrap()
    }

    /// Number of nodes; no block is lost or lent twice (the whole test runs in
    /// one reclaim scope), and no node has a single child to be joined with.
    fn check_nodes(b: &Backend, a: &Allocator, t: &Trie, joined: bool) -> usize {
        let mut nodes = Vec::new();
        Trie::visit_nodes(b, t.root, &t.crypto, &mut |addr| nodes.push(addr)).unwrap();
        let free: u64 = a.free_extents().iter().map(|e| e.1).sum();
        assert_eq!(nodes.len() as u64 * u64::from(NODE_ALLOC_SIZE) + free, a.live_hwm() - a.data_start());
        for &addr in nodes.iter().filter(|_| joined) {
            let block = read_node_with_backup(b, addr, &t.crypto).unwrap();
            if block[OFF_KIND] == KIND_INTERNAL {
                let node = Internal::decode(&block).unwrap();
                let long = node.prefix.len() > MAX_PREFIX_LEN / 2;
                assert!(node.children().len() != 1 || node.term.is_some() || long, "a node with one child at {addr:#x}");
            }
        }
        nodes.len()
    }

    /// `put`, `remove`, `scan_prefix` and `compact` against a map, on a new trie
    /// and on one with the nodes of the formats before v14.
    #[test]
    fn trie_agrees_with_a_map() {
        use std::collections::BTreeMap;
        for cipher in [crate::crypto::CIPHER_NONE, crate::crypto::CIPHER_AES256_GCM] {
            for (old, wide) in [(false, false), (true, false), (false, true), (true, true)] {
                let (_dir, mut b, mut a) = make_backend_and_alloc();
                a.begin_reclaim_scope();
                let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
                let mut next = |n: u64| {
                    x ^= x << 13;
                    x ^= x >> 7;
                    x ^= x << 17;
                    x % n
                };
                // Few letters: many shared beginnings and keys within keys.
                // `wide`: keys like uuids, most of them in few slots of the root.
                let key = |next: &mut dyn FnMut(u64) -> u64| {
                    let mut k: Vec<u8> = Vec::new();
                    if wide {
                        let n = next(1_500);
                        k.extend_from_slice(&hash128(&n.to_le_bytes())[..if n.is_multiple_of(100) { 1 } else { 16 }]);
                        k[0] = if n.is_multiple_of(3) { k[0] } else { k[0] % 3 };
                        return k;
                    }
                    for _ in 0..next(5) {
                        let part: &[u8] = [&b"/a"[..], b"/a/directory", b"/ab", b"x", b"\0\xff"][next(5) as usize];
                        k.extend_from_slice(part);
                    }
                    if next(40) == 0 {
                        k.resize(3_000 + next(900) as usize, b'l');
                    }
                    k
                };
                let mut model: BTreeMap<Vec<u8>, Vec<u8>> = BTreeMap::new();
                let mut t = if old {
                    for i in 0..if wide { 400 } else { 60 } {
                        let k: Vec<u8> = key(&mut next).into_iter().take(40).collect();
                        model.insert(k, v(i));
                    }
                    let crypto = NodeCrypto::new(cipher, &TEST_KEY);
                    let keys: Vec<_> = model.clone().into_iter().collect();
                    let root = write_old_nodes(&mut b, &mut a, &crypto, &keys, 0);
                    Trie::open(root, cipher, &TEST_KEY)
                } else {
                    Trie::create(&mut b, &mut a, cipher, &TEST_KEY).unwrap()
                };
                let before = check_nodes(&b, &a, &t, false);
                for step in 0..if wide { 4_000 } else { 600u64 } {
                    let k = key(&mut next);
                    // Grows to the middle, then shrinks.
                    let grow = if step % 2_000 < 1_000 { 7 } else { 2 };
                    match next(10) {
                        n if n < grow => assert_eq!(t.put_returning_old(&mut b, &mut a, &k, &v(step)).unwrap(), model.insert(k, v(step))),
                        n if n < 8 => assert_eq!(t.remove_returning_old(&mut b, &mut a, &k).unwrap(), model.remove(&k)),
                        _ if next(6) == 0 => {
                            let half = a.live_hwm() / 2;
                            let from = [0..0, half..u64::MAX, 0..half][next(3) as usize].clone();
                            t.compact(&mut b, &mut a, &from).unwrap();
                            if step % 3 == 0 {
                                t.pack(&mut b, &mut a).unwrap();
                            }
                        }
                        _ => {
                            let k = if wide { k[..1].to_vec() } else { k };
                            let want: Vec<_> = model.iter().filter(|(m, _)| m.starts_with(&k)).map(|(m, v)| (m.clone(), v.clone())).collect();
                            assert_eq!(t.scan_prefix(&b, &k).unwrap(), want, "step {step}");
                        }
                    }
                    let k = key(&mut next);
                    assert_eq!(t.get(&b, &k).unwrap(), model.get(&k).cloned(), "step {step}");
                    if step % if wide { 100 } else { 20 } == 0 {
                        check_nodes(&b, &a, &t, !old);
                    }
                }
                t.pack(&mut b, &mut a).unwrap();
                let nodes = check_nodes(&b, &a, &t, true);
                let held: usize = model.iter().map(|(k, v)| 3 + k.len() + v.len()).sum();
                assert!(nodes <= 4 * held / PAYLOAD_CAP_GCM + 2, "{nodes} nodes for {} keys of {held} bytes ({before} at the start)", model.len());
                assert_eq!(t.scan_prefix(&b, b"").unwrap(), model.into_iter().collect::<Vec<_>>());
            }
        }
    }

    #[test]
    fn trie_1000_keys() {
        let (_dir, mut b, mut a) = make_backend_and_alloc();
        let mut trie = Trie::create(&mut b, &mut a, crate::crypto::CIPHER_NONE, &TEST_KEY).expect("create");
        let pairs: Vec<([u8; 16], u64)> = (0u32..1000)
            .map(|i| (hash128(&i.to_le_bytes()), i as u64))
            .collect();
        for (k, val) in &pairs {
            trie.put(&mut b, &mut a, k, &v(*val)).expect("put");
        }
        for (k, val) in &pairs {
            assert_eq!(trie.get(&b, k).expect("get"), Some(v(*val)), "key {k:?}");
        }
    }

    /// Build a trie of `n` prefix-heavy path keys, optionally inside a reclaim
    /// scope, verify every key reads back, and return the final forward frontier.
    fn build_prefix_trie_frontier(scope: bool, n: u64) -> u64 {
        let (_dir, mut b, mut a) = make_backend_and_alloc();
        let mut trie =
            Trie::create(&mut b, &mut a, crate::crypto::CIPHER_NONE, &TEST_KEY).expect("create");
        if scope {
            a.begin_reclaim_scope();
        }
        for i in 0..n {
            let key = format!("/mid/tile_{i:04}/patch");
            trie.put(&mut b, &mut a, key.as_bytes(), &v(i)).expect("put");
        }
        if scope {
            a.end_reclaim_scope();
        }
        // Correctness must hold regardless of reclamation.
        for i in 0..n {
            let key = format!("/mid/tile_{i:04}/patch");
            assert_eq!(trie.get(&b, key.as_bytes()).expect("get"), Some(v(i)), "key {i}");
        }
        a.live_hwm()
    }

    /// Within a reclaim scope the CoW trie recycles superseded spine nodes,
    /// so building the SAME key set grows the forward frontier dramatically less
    /// than without a scope — while every key still reads back correctly.
    #[test]
    fn trie_reclaim_scope_shrinks_frontier() {
        let n = 300;
        let without = build_prefix_trie_frontier(false, n);
        let with = build_prefix_trie_frontier(true, n);
        assert!(
            with < without,
            "reclaim frontier {with} must be below non-reclaim {without}",
        );
        // Prefix-heavy keys re-copy a deep shared spine per put; reclamation must
        // cut the frontier by a large factor (well over 3×).
        assert!(
            with.saturating_mul(3) < without,
            "reclaim should cut frontier by >3×: with={with} without={without}",
        );
    }

    /// A put of the value that is there writes nothing.  Before, every write
    /// to a file copied the nodes of its whole path.
    #[test]
    fn an_unchanged_put_writes_nothing() {
        let (_dir, mut b, mut a) = make_backend_and_alloc();
        let mut trie =
            Trie::create(&mut b, &mut a, crate::crypto::CIPHER_NONE, &TEST_KEY).expect("create");
        // A leaf, and a value at an inner node ("/a" ends where "/ab" goes on).
        for (i, k) in ["/a", "/ab", "/c/d"].iter().enumerate() {
            trie.put(&mut b, &mut a, k.as_bytes(), &v(i as u64)).expect("put");
        }
        let (root, hwm, writes) = (trie.root(), a.live_hwm(), b.write_ops());
        for (i, k) in ["/a", "/ab", "/c/d"].iter().enumerate() {
            let old = trie.put_returning_old(&mut b, &mut a, k.as_bytes(), &v(i as u64)).expect("put");
            assert_eq!(old, Some(v(i as u64)), "{k}");
        }
        assert_eq!((trie.root(), a.live_hwm(), b.write_ops()), (root, hwm, writes));
    }

    /// Reclamation must not corrupt removals — remove inside a scope, then
    /// verify the surviving keys and the removed key's absence.
    #[test]
    fn trie_reclaim_scope_remove_is_correct() {
        let (_dir, mut b, mut a) = make_backend_and_alloc();
        let mut trie =
            Trie::create(&mut b, &mut a, crate::crypto::CIPHER_NONE, &TEST_KEY).expect("create");
        a.begin_reclaim_scope();
        for i in 0..50u64 {
            let key = format!("/db/store/{i:03}");
            trie.put(&mut b, &mut a, key.as_bytes(), &v(i)).expect("put");
        }
        // Remove every even key inside the scope.
        for i in (0..50u64).step_by(2) {
            let key = format!("/db/store/{i:03}");
            assert!(trie.remove(&mut b, &mut a, key.as_bytes()).expect("remove"), "remove {i}");
        }
        a.end_reclaim_scope();
        for i in 0..50u64 {
            let key = format!("/db/store/{i:03}");
            let got = trie.get(&b, key.as_bytes()).expect("get");
            if i % 2 == 0 {
                assert_eq!(got, None, "even key {i} must be gone");
            } else {
                assert_eq!(got, Some(v(i)), "odd key {i} must survive");
            }
        }
    }

    #[test]
    fn trie_scan_prefix_sorted() {
        let (_dir, mut b, mut a) = make_backend_and_alloc();
        let mut trie = Trie::create(&mut b, &mut a, crate::crypto::CIPHER_NONE, &TEST_KEY).expect("create");
        for i in 0u8..10 {
            let k = [0x01, i, 0, 0];
            trie.put(&mut b, &mut a, &k, &v(i as u64)).expect("put 0x01");
        }
        for i in 0u8..5 {
            let k = [0x02, i, 0, 0];
            trie.put(&mut b, &mut a, &k, &v(i as u64 + 100)).expect("put 0x02");
        }
        let results = trie.scan_prefix(&b, &[0x01u8]).expect("scan");
        assert_eq!(results.len(), 10);
        for w in results.windows(2) {
            assert!(w[0].0 <= w[1].0, "sorted");
        }
        let all = trie.scan_prefix(&b, &[]).expect("scan all");
        assert_eq!(all.len(), 15);
        for w in all.windows(2) {
            assert!(w[0].0 <= w[1].0, "sorted");
        }
    }

    #[test]
    fn trie_scan_prefix_no_match() {
        let (_dir, mut b, mut a) = make_backend_and_alloc();
        let mut trie = Trie::create(&mut b, &mut a, crate::crypto::CIPHER_NONE, &TEST_KEY).expect("create");
        trie.put(&mut b, &mut a, &[0xAAu8; 4], &v(99)).expect("put");
        assert!(trie.scan_prefix(&b, &[0xBB]).expect("scan").is_empty());
    }

    #[test]
    fn key_catalog_full_uuid_roundtrip() {
        let (_dir, mut b, mut a) = make_backend_and_alloc();
        let mut kc = KeyCatalog::create(&mut b, &mut a, crate::crypto::CIPHER_NONE, &TEST_KEY).expect("create");
        let uuid = new_uuid();
        kc.put_path(&mut b, &mut a, b"/foo/bar", &uuid).expect("put");
        assert_eq!(kc.get_path(&b, b"/foo/bar").expect("get"), Some(uuid));
        assert_eq!(kc.get_path(&b, b"/nope").expect("get"), None);
    }

    #[test]
    fn key_catalog_aliases() {
        // Two paths → same uuid (hardlink/alias).
        let (_dir, mut b, mut a) = make_backend_and_alloc();
        let mut kc = KeyCatalog::create(&mut b, &mut a, crate::crypto::CIPHER_NONE, &TEST_KEY).expect("create");
        let uuid = new_uuid();
        kc.put_path(&mut b, &mut a, b"/foo/bar", &uuid).expect("put 1");
        kc.put_path(&mut b, &mut a, b"/foo/bar-link", &uuid).expect("put 2");
        assert_eq!(kc.get_path(&b, b"/foo/bar").expect("g"), Some(uuid));
        assert_eq!(kc.get_path(&b, b"/foo/bar-link").expect("g"), Some(uuid));
    }

    /// The index from units to paths says what a scan says, after every kind
    /// of change and after a step back to an earlier root.
    #[test]
    fn paths_of_follows_the_catalog() {
        let (_dir, mut b, mut a) = make_backend_and_alloc();
        let mut kc = KeyCatalog::create(&mut b, &mut a, crate::crypto::CIPHER_NONE, &TEST_KEY).expect("create");
        let units: Vec<Uuid> = (0..5u8).map(|i| [i + 1; 16]).collect();
        let check = |kc: &KeyCatalog, b: &Backend| {
            let all = kc.scan_paths(b, &[]).unwrap();
            for u in &units {
                let want: Vec<Vec<u8>> = all.iter().filter(|(_, v)| v == u).map(|(k, _)| k.clone()).collect();
                assert_eq!(kc.paths_of(b, u).unwrap(), want);
            }
        };
        check(&kc, &b);
        let mut early = kc.root();
        for i in 0..200usize {
            let path = format!("/p{}", (i * 7) % 60);
            if i % 4 == 3 {
                kc.remove_path(&mut b, &mut a, path.as_bytes()).unwrap();
            } else {
                // Also over a path another unit has.
                kc.put_path(&mut b, &mut a, path.as_bytes(), &units[(i * 3) % 5]).unwrap();
            }
            check(&kc, &b);
            if i == 90 {
                early = kc.root();
            }
        }
        kc.rewind(early);
        check(&kc, &b);
        kc.put_path(&mut b, &mut a, b"/after", &units[0]).unwrap();
        check(&kc, &b);
        assert_eq!(kc.paths_of(&b, &[9; 16]).unwrap(), Vec::<Vec<u8>>::new());
    }

    #[test]
    fn id_catalog_put_get() {
        let (_dir, mut b, mut a) = make_backend_and_alloc();
        let mut ic = IdCatalog::create(&mut b, &mut a, crate::crypto::CIPHER_NONE, &TEST_KEY).expect("create");
        let uuid = new_uuid();
        let record_addr: u64 = 0x0000_0001_0000_0000;
        ic.put_uuid(&mut b, &mut a, &uuid, record_addr).expect("put");
        assert_eq!(ic.get_uuid(&b, &uuid).expect("get"), Some(record_addr));
        assert_eq!(ic.get_uuid(&b, &[0u8; 16]).expect("missing"), None);
    }

    #[test]
    fn trie_backup_recovery_after_primary_corrupt() {
        let (_dir, mut b, mut a) = make_backend_and_alloc();
        let mut trie = Trie::create(&mut b, &mut a, crate::crypto::CIPHER_NONE, &TEST_KEY).expect("create");
        let key = hash128(b"important-file");
        trie.put(&mut b, &mut a, &key, &v(0xCAFE)).expect("put");
        let root_primary = trie.root();
        b.write_at(root_primary, &[0xFFu8; 64]).expect("corrupt primary");
        assert_eq!(trie.get(&b, &key).expect("recover"), Some(v(0xCAFE)));
    }

    // ── Leaves ─────────────────────────────────────────────────────────────────

    /// A leaf block with `payload`, as [`read_node_with_backup`] returns it.
    fn leaf_block(kind: u8, payload: &[u8]) -> [u8; NODE_BLOCK_SIZE] {
        let mut block = [0u8; NODE_BLOCK_SIZE];
        block[..4].copy_from_slice(&NODE_MAGIC);
        block[OFF_KIND] = kind;
        block[OFF_PAYLOAD..OFF_PAYLOAD + payload.len()].copy_from_slice(payload);
        block
    }

    #[test]
    fn leaves_hold_what_was_put_in() {
        let e = |k: &[u8], n: u64| (k.to_vec(), v(n));
        for entries in [
            vec![e(b"", 1)],
            vec![e(b"/one", 1)],
            vec![e(b"", 1), e(b"\0", 2)],
            vec![e(b"/a", 1), e(b"/a/b", 2), e(b"/a/c", 3), e(b"/b", 4)],
            vec![(b"/x".to_vec(), vec![]), (b"/xy".to_vec(), vec![7; MAX_VAL_LEN])],
            (0..150u64).map(|i| (i.to_be_bytes().repeat(2), v(i))).collect(),
        ] {
            assert!(fits(&entries));
            let (kind, payload) = encode_entries(&entries);
            assert_eq!(payload.len(), leaf_len(&entries));
            let block = leaf_block(kind, &payload);
            assert_eq!(decode_entries(&block).unwrap(), entries);
            for (key, val) in &entries {
                assert_eq!(find_in_leaf(&block, key).unwrap().as_ref(), Some(val));
                assert_eq!(find_in_leaf(&block, &[key, &b"\0?"[..]].concat()).unwrap(), None);
            }
            assert_eq!(find_in_leaf(&block, b"\xff").unwrap(), None);
        }
        let longest = [(vec![b'k'; MAX_KEY_LEN], vec![1; MAX_VAL_LEN])];
        assert!(fits(&longest));
    }

    /// Lengths beyond the payload and keys out of order are errors, not panics.
    #[test]
    fn damaged_leaves_are_refused() {
        let two = encode_entries(&[(b"/aa".to_vec(), v(1)), (b"/ab".to_vec(), v(2))]).1;
        let with = |at: usize, bytes: &[u8]| {
            let mut p = two.clone();
            p[at..at + bytes.len()].copy_from_slice(bytes);
            p
        };
        let max_key = (MAX_KEY_LEN as u16).to_le_bytes();
        for (what, kind, payload) in [
            ("key beyond the payload", KIND_LEAF, vec![0xff, 0xff, 0]),
            ("value too long", KIND_LEAF, vec![4, 0, MAX_VAL_LEN as u8 + 1, 1, 2, 3, 4]),
            ("both too long", KIND_LEAF, vec![max_key[0], max_key[1], MAX_VAL_LEN as u8 + 1]),
            ("unknown kind", 3, vec![0; 8]),
            ("no entry", KIND_LEAVES, with(0, &[0, 0])),
            ("one entry", KIND_LEAVES, with(0, &[1, 0])),
            ("more entries than there are", KIND_LEAVES, with(0, &[0xff, 0xff])),
            ("common part beyond the payload", KIND_LEAVES, with(2, &[0xff, 0xff])),
            ("rest beyond the payload", KIND_LEAVES, with(6, &[0xff, 0xff])),
            ("the same key twice", KIND_LEAVES, with(21, b"a")),
        ] {
            let block = leaf_block(kind, &payload);
            assert!(matches!(decode_entries(&block), Err(Error::Integrity(_))), "{what}");
        }
        assert_eq!(decode_entries(&leaf_block(KIND_LEAVES, &two)).unwrap().len(), 2);
    }

    /// Only a leaf can be in several slots, and a leaf with keys of another
    /// place is not split.
    #[test]
    fn nodes_out_of_place_are_refused() {
        let (_dir, mut b, mut a) = make_backend_and_alloc();
        let crypto = NodeCrypto::new(crate::crypto::CIPHER_NONE, &TEST_KEY);
        let mut below = Internal::empty();
        below.term = Some(v(1));
        let mut top = Internal::empty();
        let below = alloc_internal_cow(&mut b, &mut a, &crypto, below).unwrap();
        top.slots[3..6].fill(below);
        let root = alloc_internal_cow(&mut b, &mut a, &crypto, top).unwrap();
        let mut t = Trie::open(root, crate::crypto::CIPHER_NONE, &TEST_KEY);
        let refused = |r: Result<()>| assert!(matches!(r, Err(Error::Integrity(_))), "{r:?}");
        refused(t.get(&b, &[4]).map(drop));
        refused(t.scan_prefix(&b, b"").map(drop));
        refused(t.put(&mut b, &mut a, &[4], &v(2)));
        refused(t.remove(&mut b, &mut a, &[4]).map(drop));
        refused(Trie::for_each_node_block(&b, root, &crypto, &mut |_| {}));

        let foreign: Vec<Entry> = (0..140u64).map(|i| (i.to_be_bytes().repeat(2), v(i))).collect();
        let leaf = alloc_leaf_cow(&mut b, &mut a, &crypto, &foreign).unwrap();
        let mut top = Internal::empty();
        top.prefix = vec![9; 20];
        top.slots[3] = leaf;
        t.root = alloc_internal_cow(&mut b, &mut a, &crypto, top).unwrap();
        let key = |last: u8| [&[9; 20][..], &[3, last], &[7; 2_000]].concat();
        refused((0..3).try_for_each(|i| t.put(&mut b, &mut a, &key(i), &v(1))));
    }

    /// `entries` in a new trie: at most `most` nodes, and `remove` joins what is
    /// left when most keys go.
    fn few_nodes(entries: &[Entry], most: usize) {
        let (_dir, mut b, mut a) = make_backend_and_alloc();
        a.begin_reclaim_scope();
        let mut t = Trie::create(&mut b, &mut a, crate::crypto::CIPHER_NONE, &TEST_KEY).unwrap();
        for (key, val) in entries {
            t.put(&mut b, &mut a, key, val).unwrap();
        }
        let nodes = check_nodes(&b, &a, &t, true);
        assert!(nodes <= most, "{nodes} nodes");
        assert!(entries.iter().all(|(k, _)| t.depth(&b, k).unwrap() <= 4));
        for (key, _) in entries.iter().filter(|(k, _)| k[k.len() - 4] % 8 != 0) {
            assert!(t.remove(&mut b, &mut a, key).unwrap());
        }
        let left = check_nodes(&b, &a, &t, true);
        assert!(left * 2 <= nodes, "{left} of {nodes} nodes");
        t.pack(&mut b, &mut a).unwrap();
        assert!(check_nodes(&b, &a, &t, true) <= left);
    }

    /// Before, 5000 units took 5000 leaves and 256 nodes above them.
    #[test]
    fn many_uuids_take_few_nodes() {
        few_nodes(&(0..5_000u64).map(|i| (hash128(&i.to_le_bytes()).to_vec(), v(i))).collect::<Vec<_>>(), 80);
    }

    #[test]
    fn many_paths_take_few_nodes() {
        let path = |i: u64| format!("/project/src/dir{}/file{i}.rs", i / 40).into_bytes();
        few_nodes(&(0..5_000).map(|i| (path(i), vec![1; 16])).collect::<Vec<_>>(), 110);
    }
}
