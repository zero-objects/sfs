//! Engine-level revocation tests (`Engine::revoke`): owner-only and batched
//! multi-remove in ONE re-key.
//!
//! Moved unchanged from `sfs-saas/tests/revocation_e2e.rs` (tests (b) and (c))
//! when the SaaS server dropped its data routes; neither test used the server.
//!
//! Tests:
//! (b) `revoke_is_owner_only` — a non-owner member B calling `revoke` → Err, with
//!     no mutation (key_epoch + Writer-Set unchanged).
//! (c) `multi_remove_drops_all_in_one_rekey` — revoke with remove = [B, D] drops
//!     BOTH writers in ONE re-key (single key_epoch bump, single Writer-Set epoch
//!     advance); both removed writers' writes are rejected afterward.

#![forbid(unsafe_code)]

use std::path::PathBuf;

use sfs_core::crypto::Identity;
use sfs_core::version::store::Engine;

// ── Test helpers (mirrored from sfs-saas revocation_e2e.rs) ───────────────────

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let mut p = std::env::temp_dir();
        p.push(format!(
            "sfs-revocation-e2e-{label}-{}-{}",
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
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Owner A's signing seed.
const OWNER_SEED: [u8; 32] = [0x11u8; 32];
/// B — member + reader, the party being REVOKED.
const B_SEED: [u8; 32] = [0x22u8; 32];
/// C — reader that REMAINS after revocation.
const C_SEED: [u8; 32] = [0x33u8; 32];
/// D — a second member removed in the multi-remove test.
const D_SEED: [u8; 32] = [0x44u8; 32];

/// Content key BEFORE revocation.
const OLD_ROOT_KEY: [u8; 32] = [0xA0u8; 32];
/// Content key AFTER revocation (the fresh key supplied by the owner to `revoke`).
const NEW_ROOT_KEY: [u8; 32] = [0xB1u8; 32];

/// Pre-revocation content at /x.
const CONTENT_X: &[u8] = b"revocation-e2e-pre-rekey-content-x";

/// Ed25519 signing pubkey for a seed (the Writer-Set member identity).
fn signing_pubkey(seed: &[u8; 32]) -> [u8; 32] {
    sfs_core::crypto::sign::keypair_from_seed(seed).0
}

/// X25519 public key for a seed (the key-grant recipient identity).
fn x25519_pubkey(seed: &[u8; 32]) -> [u8; 32] {
    Identity::from_seed(seed).x25519_pubkey()
}

// ── Test (b): revoke is owner-only ────────────────────────────────────────────

#[test]
fn revoke_is_owner_only() {
    let tmp = TempDir::new("rev-owneronly");
    let b_signing = signing_pubkey(&B_SEED);

    // A creates the container and adds B as a member.
    {
        let mut engine_a =
            Engine::create_writerset_with_key(tmp.path(), OLD_ROOT_KEY, OWNER_SEED)
                .expect("A: create");
        engine_a.add_writer(b_signing).expect("A: add_writer B");
    } // flushed to disk

    // B (a member, not the owner) opens with its own signing key and tries to revoke.
    let mut engine_b = Engine::open_writerset_with_key(tmp.path(), OLD_ROOT_KEY, B_SEED)
        .expect("B: open as member");
    assert_eq!(engine_b.key_epoch(), 0, "pre-call key_epoch is 0");

    let result = engine_b.revoke(&NEW_ROOT_KEY, &[], &[]);
    assert!(
        result.is_err(),
        "a non-owner member must NOT be able to revoke (owner-only, R6)"
    );

    // No mutation: key_epoch unchanged and B still a member.
    assert_eq!(
        engine_b.key_epoch(),
        0,
        "failed revoke must not bump key_epoch"
    );
    assert!(
        engine_b
            .current_writer_set()
            .expect("writer set")
            .contains(&b_signing),
        "failed revoke must not alter the Writer-Set"
    );
}

// ── Test (c): multi-remove drops all targets in ONE re-key ────────────────────

#[test]
fn multi_remove_drops_all_in_one_rekey() {
    let tmp = TempDir::new("rev-multi");

    let b_signing = signing_pubkey(&B_SEED);
    let d_signing = signing_pubkey(&D_SEED);
    let c_x25519 = x25519_pubkey(&C_SEED);

    let mut engine_a = Engine::create_writerset_with_key(tmp.path(), OLD_ROOT_KEY, OWNER_SEED)
        .expect("A: create");
    engine_a.set_local_alias(1);
    engine_a.add_writer(b_signing).expect("A: add_writer B");
    engine_a.add_writer(d_signing).expect("A: add_writer D");
    engine_a.create_unit("/x").expect("A: create /x");
    engine_a.write("/x", 0, CONTENT_X).expect("A: write /x");

    // Pre-revoke epochs: create(0) + add B(1) + add D(2) → Writer-Set epoch 2.
    let ws_epoch_before = engine_a.current_writer_set().unwrap().epoch;
    assert_eq!(ws_epoch_before, 2, "two add_writer calls → epoch 2");
    assert_eq!(engine_a.key_epoch(), 0);

    // Revoke BOTH B and D in one call — the batched remove builds ONE successor.
    let grants = engine_a
        .revoke(&NEW_ROOT_KEY, &[c_x25519], &[b_signing, d_signing])
        .expect("A: multi-remove revoke must succeed");
    assert_eq!(grants.len(), 1, "one remaining reader → one re-grant");

    // Exactly ONE re-key (key_epoch 0→1) and ONE Writer-Set epoch advance (2→3).
    assert_eq!(engine_a.key_epoch(), 1, "exactly one re-key");
    let ws = engine_a.current_writer_set().expect("writer set");
    assert_eq!(
        ws.epoch,
        ws_epoch_before + 1,
        "both removals landed in ONE successor (single epoch advance)"
    );

    // BOTH writers dropped from current membership; the owner remains.
    assert!(!ws.contains(&b_signing), "B dropped");
    assert!(!ws.contains(&d_signing), "D dropped");
    assert!(ws.contains(&signing_pubkey(&OWNER_SEED)), "owner remains");
    // Both land in the owner-signed removed tombstone (still readers).
    assert!(ws.removed.contains(&b_signing), "B tombstoned");
    assert!(ws.removed.contains(&d_signing), "D tombstoned");

    // Re-keyed /x still readable by the owner (lossless).
    assert_eq!(engine_a.read("/x").expect("A: read /x"), CONTENT_X);

    drop(engine_a); // flush

    // Both removed writers' writes are rejected afterward (even given the NEW key).
    for seed in [B_SEED, D_SEED] {
        let mut e = Engine::open_writerset_with_key(tmp.path(), NEW_ROOT_KEY, seed)
            .expect("open re-keyed container with removed writer's signing key");
        e.set_local_alias(9);
        assert!(
            e.create_unit("/forge").is_err(),
            "a writer removed in the batched re-key must be rejected at write time (R2)"
        );
    }
}
