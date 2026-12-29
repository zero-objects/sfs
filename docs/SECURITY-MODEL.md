# sfs — Security Model & Guarantees (Developer Preview)

Honest statement of what sfs protects, against whom, and where the edges are.
If a claim is not on this page, sfs does not make it.

**Status:** developer preview. The cryptographic composition has **not** been
independently audited. Standard primitives, careful engineering, extensive
tests — but do not protect life-critical data with unaudited software.

## 1. Threat model

| Adversary | Protected? | Mechanism |
|---|---|---|
| **Stolen disk / backup medium** (at-rest) | ✅ | In encrypted suites every stream is sealed: content (AES-256-GCM with a random nonce per block, or XTS with a per-fragment tweak), unit records + catalog trie nodes + FS-meta streams (GCM under the metadata subkey). The current reader writes format v14 and reads v12 and v13, which it lifts to v14. Optional uniform block padding (`create_padded`) blunts size fingerprinting. `CIPHER_NONE` is explicitly plaintext. |
| **The sync/SaaS server** (honest-but-curious) | ✅ contents, ⚠️ patterns | Since 1.0.0-rc.3 the server keeps accounts only and relays ring entries between the peers of a container; it never receives key material, paths, or plaintext. This is **client-side-encrypted transport**, not metadata-oblivious or cryptographic zero knowledge. The relay **does** see: account identity, the channel id and the channel access secret (both derived from the root key; the root key is not derivable from them), the number of channels per account (one per container), entry sizes and times, and the entry header (kind, client id). The entry body travels through it with unit uuid, version vector, fragment numbers and versions in the clear (kinds 1 and 2), the Writer-Set (kind 3), and the grantee's X25519 key with the sealed grant (kind 4); from the uuids it can count the units of a container. The Writer-Set is signed by the owner but **not encrypted**: it shows the owner's public key, the public keys of the members and of the removed members (with the key epoch of each removal), the Writer-Set epoch and the key epoch. The same keys in the Writer-Sets of several channels link those containers to one owner or member, also across accounts. It also sees who posts and reads when and from which entry number (access patterns). With an account's **reading client** switched on (`SFS_READER_PATH`), the server also holds sealed records, blocks, Writer-Set, key grants, version vectors and sizes at rest; the reading client has no key. See `docs/references/relay-protocol.md`. Traffic analysis is *not* defended. |
| **A removed collaborator** (revocation) | ⚠️ partial | **Cryptographically ✅:** Writer-Set removal + root-key rotation (epoch-gated); the clients check the Writer-Set epoch and `WriterSet::accepts`; the reading client refuses a lower Writer-Set epoch; removed members keep attribution on their past records but cannot write or decrypt new epochs, and hold no secret for the new channel. **At the account level ❌** while it holds the account's password or a valid account token (the replicas of a container share one account): it can switch the reading client off and on, push the container's channel out of the account's channels (LRU), fill the account's ring byte budget, hold the account's concurrent ring reads and drain its rate bucket. Remedy: change the account password at a revocation; that ends every other session of the account at once (section 4). |
| **A malicious writer inside the Writer-Set** | ⚠️ partial | Signatures give attribution and reject non-member writes fail-closed. A *current* member can still write garbage content — that is what membership means. MVCC history + commits give recovery. |
| **Malicious container file** (parser attack) | ✅ hardened + fuzzed | All decoders are hand-rolled, length-checked, CRC/AEAD-gated, `#![forbid(unsafe_code)]`. Adversarial proptest suites assert error-not-panic on every CI run; a coverage-guided libFuzzer campaign (`fuzz/`, 6 decoder targets) ran ~58M executions with zero crashes. Re-run before each release. |
| **A process on the same host with your privileges** | ❌ out of scope | It can read keys from your process memory. OS-level isolation is the boundary. Advisory locking prevents *accidental* double-writers, not sabotage. |
| **Network active attacker** | ✅ transport | TLS (rustls with `aws-lc-rs`, h2/h3; X25519MLKEM768 where the other side has it), pinned trust root, SRP-authenticated accounts, bearer tokens with TTL + persistence, rate limiting with real-IP hardening (P7H). |

## 2. Key hierarchy (what unlocks what)

```
passphrase ──Argon2id──► root key (32 B, never leaves the client)
    root key ──HKDF──► one suite-specific container content key
                       (GCM: 32 B, XTS: 64 B)
        block context ──► GCM: authenticated with the block, whose nonce is
                          random; XTS: per-fragment tweak
    root key ──HKDF──► metadata subkey K_m (records, trie nodes, meta streams)
    root key ──seal──► key grants (sharing), recovery blob (SRP-guarded)
Writer identity: Ed25519 keypair (seed-derived), membership via Writer-Set
    (owner-signed, epoch-versioned, tombstoned removals).
```

Rotation: `rotate_root_key` (epoch bump, incremental re-key propagation),
`recipher` (content cipher suite change). Both crash-safe, both tested.

## 3. What the server can never do

- Read file contents, file names/paths, FS metadata, or DB records/values.
- Forge unit records that clients accept (signature verification is
  client-side and fail-closed: in WriterSet mode gated on
  `WriterSet::accepts`, in Signed mode on the container's writer key; in
  Unsigned mode there is no signature to check).
- Make a client accept a lower Writer-Set epoch: there is no anti-downgrade
  check at the relay any more (the server-side enforcement was removed in
  rc.3, see CHANGELOG); the client checks the epoch and the owner's
  signature.  The relay can still withhold or delay entries, and the
  operator can make F7 against the reading client deliver an outdated
  state without a report (section 4).

## 4. Known limitations (deliberate honesty)

1. **No independent audit.** The composition (not the primitives) is the risk.
2. **Access-pattern & size metadata at the server** (see table). Padding is
   optional and coarse.
3. **Advisory lock** = protection against accidental concurrent engines, not
   against hostile processes. Measured boundary (D12/E-07, 2026-07-16):
   - **Two FUSE engines** on one container file: the second `sfs-mount` is
     refused (`try_lock` `WouldBlock` → "container is locked by another
     process"); the lock releases cleanly on unmount/crash. ✓
     On Windows the open file itself keeps other writers out; other programs
     can read it, for a backup.
   - **Two kernel mounts of the same block device**: safe — the VFS
     (`get_tree_bdev`) shares ONE superblock across both mountpoints (bind-like),
     not two independent writers.
   - **FUSE ↔ kernel, Linux** (since 1.0.0-rc.3): an engine that writes claims
     a block device (`O_EXCL`), as a mount does; whoever comes second is
     refused. On a loop device it locks the file behind it as well, and an
     engine that opens the file refuses it while a loop device over it is
     mounted or in use. `mount.sfs`, which `mount -t sfs` calls, refuses a
     container that an engine has open. **Not covered:** a kernel mount of a
     file that `sfs-mount` has open when it goes past `mount.sfs` (`mount -i`,
     `mount(2)`): the driver cannot see the lock of the file behind a loop
     device, and two writers corrupt the container.
4. **Known limits of SaaS peering, Part A** (1.0.0-rc.3):
   - **The first Writer-Set anchors the reading client.**  A reading client
     that holds none has no owner key and refuses grants (409).  The first set
     it receives for a channel, any one whose own owner signature verifies,
     becomes its anchor; from then on it takes no set of another owner or
     another container.  Whoever holds a channel token of the account can post
     that first set, and the operator can put one there.  Replicas do not take
     it (they check the owner, the container and the signature), but F7 against
     that reading client then brings them no Writer-Set and no grants.  Remedy:
     the owner switches the reading client off, which deletes its copy, and on
     again, and is the first to publish.
   - **A member's first copy names the owner.**  A member opens a copy of the
     container it was handed, with a grant; both are checked against the owner
     key in that copy.  Somebody who hands over another container with a grant
     of its own passes this check.  Compare the owner's fingerprint
     (`sfs-info`, "Owner fpr") over another channel before the first write.
   - **Relay metadata:** channel id, access secret, sizes, times and entry
     headers are visible to the operator (see the table in section 1).
   - **Reading client at rest:** with it switched on, ciphertext, version
     vectors and sizes lie on the server, encrypted by the clients and, with
     `SFS_AT_REST_MODE=aead`, again by the server.
   - **Replicas that meet (mediation).**  With the reading client off, a
     replica that follows (`sfs-sync run --follow`, `sfsd --relay`) answers the
     other replicas of its channel, over QUIC or a stream the relay passes on.
     Both sides prove a key derived from the root key (TLS 1.3, raw Ed25519
     public keys); the relay and an account holder without the root key do not
     get past the handshake.  What stays:
     - The replicas of a channel learn each other's IP addresses, in their own
       network and as the relay sees them, and so does whoever holds a channel
       token.  With the reading client on, no replica shows itself.
     - The relay sees who asks whom, when, and how much; it can hide a replica
       from the others or break a connection.
     - Whoever holds a channel token can register under the id of another
       replica and so hide it, or name replicas that do not answer and so
       delay the rounds of the others.  It cannot answer in their place.
     - One that holds the root key reads the whole container over such a
       connection, as over the ring and at the reading client: a removed member
       until the re-key.  A replica only takes; what it is asked never changes it.
     - Two replicas that never run at the same time do not meet: for them the
       reading client stays the only way back into the ring, and the only one for
       a change over the direct limit.
   - **Unsigned containers** have no owner and therefore no key grants.
   - **A removed member keeps the account.**  The replicas of a container
     share one account (two accounts with the same channel id hold separate
     channels), so a removed member knows the account password.  With it, or
     with a valid account token, it can at the account level:
     - switch the reading client off (`PUT /v1/reader`): replicas that fall
       out of the ring cannot catch up until it is on again and filled;
       or on, and fill the account's share (`SFS_READER_BYTES`);
     - register up to `SFS_RING_CHANNELS_PER_ACCOUNT` (16) channels of its
       own and so push the container's channel out of the account (LRU): its
       replicas get 401, join again and need F7;
     - post to its own channels until the account's ring bytes
       (`SFS_RING_BYTES`) evict the container's entries: gaps, F7;
     - hold `SFS_RING_READERS_PER_ACCOUNT` (16) long polls: the container's
       replicas get 429;
     - drain the account's rate bucket (`SFS_RATE_TXN_PER_MIN`): 429.

     It cannot read or write the container's data (no root key of the new
     epoch, no secret of the new channel).  Remedy: change the account
     password at a revocation (`/v1/credential-update`).  The update replaces
     the SRP verifier (and optionally the wrapped key) and ends every other
     session of the account before it answers: its account tokens (also
     across a restart), its recovery-scoped tokens, its channel tokens and
     logins in progress.  Only the password-scoped token that made the call
     stays.  A removed member that changes the password first locks the
     others out; they reset it with the recovery code.
   - **Whoever holds a channel token controls what the reading client
     holds.**  That is every member, a removed member until the re-key, and
     the operator (it sees the channel secret at `register` and can join
     the channel).  At the reading client it can inflate a unit's version
     vector: `PUT vv/<uuid>` (the stored vector is joined with it), `PUT
     record/<uuid>` with a larger `x-sfs-vv`, or a kind-1/2 entry with a
     larger outer vector than its record's.  Records whose vector the stored
     frontier dominates are then dropped, and a replica whose version the
     stored vector (`have`) dominates does not push it.  It can overwrite blocks
     (`x-sfs-overwrite: 1`).  The replicas' checks (signatures, MACs) refuse
     forged records and blocks and report them, but they cannot tell an old
     or missing version from the current one: **F7 against such a reading
     client delivers an outdated state without a report.**  The ring itself
     is not affected (the receiver checks each entry; it does not use the
     entry's outer version vector).
   - **Accounts are open.**  Anyone who reaches the server can register an
     account, as long as the operator does not switch registration off
     (`SFS_REGISTRATION=off`), and store up to `SFS_READER_BYTES` at the
     reading client.  Memory, handlers and rings are bounded for the whole
     server, the number of accounts and connections is not
     (`docs/ops/self-hosting.md`).
5. **Metadata is always sealed in the current format.** Older containers that
   stored FS-meta in the clear cannot be opened by this reader — it is
   limited to v12 and later (v12 and v13 are read and lifted to v14; see `docs/references/format-versioning.md`). There is currently no
   migration implementation for such development-era images.
6. **The public test key is opt-in only (F-01, 2026-07-14).** Every frontend
   that can key a container now REFUSES to run without an explicit key source;
   the public Phase-1 constant (32 × 0x42) requires `insecure-test-key` /
   `insecure_test_key` and is loudly announced (kernel log + `/proc/mounts`).
   Before this, `mount -t sfs` without a key option — e.g. an fstab line that
   forgot it — silently mounted a real container under a key everybody knows.
7. **CIPHER_NONE containers are plaintext by contract** — a debugging/test
   mode, never a default.
8. **Fuzzing** — adversarial proptest suites run every CI build. The libFuzzer
   targets in `fuzz/` (10: records, commits, keys, headers, ring entries, request
   bodies, index records) are run by hand. The run before rc.3, 60 s per target,
   found one error, fixed there: a request list of four bytes reserved 4.7 GB.
   Longer runs are due before a production label.
9. **Fragment MACs protect against key holders only where records are signed.**
   Since format v14 a record names a MAC for every fragment.  In a Signed or
   WriterSet container the signature covers the MACs, so a holder of the root
   key without an accepted signing key cannot replace a block or the metadata.
   Two limits:
   - **Unsigned containers:** whoever holds the root key can write, and can
     compute the MACs (the integrity key comes from the root key of key epoch
     0).  They detect damage and a block that does not belong to its record,
     not a change by another key holder.
   - **Records written before v14** (rc.1, rc.2) carry no MACs and name no
     container.  A container that was lifted from v12 or v13 still accepts
     them, until the next write to the unit gives it the v14 form; refusing
     them would exclude older containers from the sync.  Until then a block is
     checked by the tag of its cipher suite alone, and under XTS or NONE not at
     all, and a holder of the root key can bring in an old record of another
     container of the same writer, with content of its own.  A WriterSet
     container made in v14 accepts none.  Where that matters, copy an older
     container into a new WriterSet container (`recovery::salvage`, whose
     `create` makes it; the command `sfs salvage` makes one that is not
     signed).  A Signed container has no Writer-Set to say how it was made and
     accepts them always.
10. **Repeated versions.**  After a failed operation, a crash or the restore of
    an older copy the next write can assign a version a second time, to other
    content.
    - **GCM:** blocks written since format v14 carry a random nonce (suite 4),
      so the two ciphertexts share no key stream.  Blocks of rc.1 and rc.2
      (suite 1) derive the nonce from the version: whoever holds both
      ciphertexts of such a pair (two images of the container, or freed space
      in one) gets the XOR of the two contents.  `Engine::recipher` to GCM or
      a re-key seals the current blocks anew; copies made before keep the old
      ones.
    - **XTS:** the tweak repeats, as it does with every overwrite under
      dm-crypt.  Two images show which 16-byte blocks are equal, not their
      content.

## 5. Format stability promise

- The on-disk format version is **14** (see `container/header.rs` ladder).
- **Read compatibility:** the engine reads v12, v13 and v14 and rejects every
  other version, older *and* newer, with `UnsupportedVersion`. The bumps up to
  v12 (v10 metadata-GCM + header MAC, v11, v12 embedded salt + one content key
  + xattr) were deliberate clean cuts, taken while the only existing
  containers were test fixtures. Details: `docs/references/format-versioning.md`.
- **Write behavior:** a fresh container is written at v14. The first changing
  call, or `sfs upgrade`, lifts a v12 or v13 container to v14 in one header
  commit; reading does not change it, and older versions do not open it
  afterwards. A v12/v13 container without the root key of key epoch 0 (re-keyed
  under rc.1/rc.2) is not lifted and stays readable.
- **Kernel driver:** accepts v14 only. It refuses v12 and v13 unchanged and
  names `sfs upgrade`, which converts them.
- **Current policy:** before a supported install base is declared, a format bump
  may still be an explicit clean cut. It must update both Rust and kernel format
  authorities, reject mismatches fail-closed, and be called out in release
  notes. There are no silent rewrites.
- **Compatibility trigger:** before the first release advertised for persistent
  user data, the project must either freeze the format or ship a documented,
  atomic, crash-safe migration path plus fixtures for every supported source
  version. Until then, v14 is not a forward/backward compatibility promise.

## 6. Component maturity labels

| Surface | Label |
|---|---|
| Core engine (container, MVCC, crypto, keyspace) | **beta** — feature-complete, extensively tested, unaudited |
| NoSQL surface (`zero-sfs-nosql`) | **beta** |
| Sync + SaaS server | **beta** |
| C-ABI (`zero-sfs-ffi`) | **beta** |
| **FS mount (FUSE/macFUSE/WinFsp)** | **experimental** — files, dirs, symlinks, hard links, nanosecond timestamps, statfs, rename, write coalescing, `user.*`/`security.*`/`trusted.*` and POSIX-ACL xattrs are implemented. Remaining boundaries include the space a container takes (470 files with 14.0 MB of content: 21.6 MB after `sfs gc`, measured on Linux with suite 4) and real-platform mount gates outside hosted CI. Not yet a general-purpose FS. |
| **Linux kernel filesystem (`sfs.ko`)** | **experimental** — full read/write path in `kernel/`, with a separate release gate in a virtual machine (KASAN, lockdep, crash states: `kernel/tools/practice`). It is not part of the portable hosted-CI guarantee and must never be mounted concurrently with FUSE on the same image (what refuses it, and what does not: section 4, item 3). |
| **WASM VFS/API (`zero-sfs-wasm`)** | **experimental** — reads and writes containers in RAM; a test in Chrome and Firefox keeps them in IndexedDB and reads them back (`crates/sfs-wasm/tests/browser`). The page holds the whole container in memory. |
