# Relay protocol — SaaS peering

Reference for the wire protocol between sfs clients and the relay of
`sfs-saas` (1.0.0-rc.3).  Source of truth is the code:

| Part | Source |
|---|---|
| Channel derivation | `crates/sfs-core/src/crypto/channel.rs` |
| Entry codec, read answers | `crates/sfs-sync/src/ring.rs` |
| Relay routes, ring limits | `crates/sfs-saas/src/relay.rs`, `config.rs` (`RingConfig`) |
| Reading client | `crates/sfs-saas/src/reader.rs`, `store_routes.rs`, `server.rs` (`reader_switch`) |
| Mediation between replicas | `crates/sfs-saas/src/mediation.rs` (protocol), `mediator.rs` (relay), `peers.rs` (client), `tls.rs` (`ReplicaTls`), `crates/sfs-sync/src/replica.rs` (questions and answers) |
| Client side | `crates/sfs-sync/src/ring_client.rs` (`RingClient`), `crates/sfs-saas/src/relay_client.rs` (`RelayConnection`), `crates/sfs-saas/src/rounds.rs` (rounds and `follow`, for `sfs-sync` and `sfsd`) |
| Key grant v3 | [`format-versioning.md`](format-versioning.md), `crates/sfs-core/src/crypto/key_grant.rs` |

The relay is a forwarder with a bounded ring per channel.  It holds no sync
data of its own.  An account can switch on a **reading client**: a
client without keys at the relay that stores every entry it sees, so that a
replica that missed the ring can catch up.  While it is off, the relay brings
replicas together that run at the same time ("Part B" below), and F7 runs
between them.

All integers are little endian.  Binary bodies have the content type
`application/octet-stream`.

## F-A1 Channel derivation

HKDF-SHA256, salt `None`, input key material the root key of the replica's
current key epoch:

| Value | IKM | Info |
|---|---|---|
| channel id (32 bytes, public name) | root key | `sfs.channel.id.v1` |
| channel secret (32 bytes, access secret) | root key | `sfs.channel.secret.v1` |
| replica seed (32 bytes, seed of the Ed25519 key between replicas) | root key | `sfs.channel.replica.v1` |
| response (32 bytes) | channel secret | `sfs.channel.resp.v1` ‖ nonce (32 bytes) |

Every replica of a container holds the root key and so derives the same
channel.  A re-key changes the root key and with it the channel (see
"Re-key" below).  The relay never sees the root key or the replica seed.

## F-A2 Joining a channel

Per account and channel id, in this order:

1. `register`: the account sends the secret.  The first registration of an
   id by an account creates the channel with that secret (trust on first use,
   per account).  The same secret again is 200.  Another secret for an id the
   account already registered is 409; the client reports it as
   `NetError::ChannelSecretMismatch` (`sfs-sync`: `RoundError::ChannelSecret`,
   exit 1; a new login does not help).  Two accounts that register the same
   id hold two separate channels.
2. `challenge`: the relay answers a random nonce (32 bytes, valid 60 s, single
   use).
3. `auth`: the client sends `nonce ‖ response` (64 bytes).  The relay compares
   the response in constant time and answers a channel token (64 hex
   characters as text, valid 1 h, held in RAM).

The channel token authenticates the ring routes and the store routes for
exactly this channel.  A channel that was removed and registered again is a new
generation: tokens of the old one answer 401.

## Routes

`<id>` is the channel id as 64 lowercase hex characters.  "Account token" is
the bearer token of a password-scoped session (`Authorization: Bearer …`),
"channel token" the token from `auth`.  Every authenticated route answers 401
for a missing, wrong or expired token and 429 when the account's rate bucket is
empty.  Every route answers 503 when the server has no memory left for the
request's body or for its answer ([`ops/self-hosting.md`](../ops/self-hosting.md)).

| Method | Path | Auth | Body | Answers |
|---|---|---|---|---|
| POST | `/v1/ch/<id>/register` | account token | secret (32 bytes) | 200 empty; 400 body not 32 bytes; 409 the account registered this id with another secret |
| POST | `/v1/ch/<id>/challenge` | account token | none | 200 nonce (32 bytes); 404 no channel |
| POST | `/v1/ch/<id>/auth` | account token | `nonce ‖ response` (64 bytes) | 200 channel token (64 hex characters); 400 body not 64 bytes; 401 unknown, used or expired nonce, or wrong response; 404 no channel |
| POST | `/v1/ch/<id>/ring` | channel token | one `SFr1` entry | 200 `seq` u64; 400 broken header, broken kind-2 entry, or (reading client on) entry that does not decode; 409 (reading client on) it refused a Writer-Set (kind 3: the blob does not open or its owner signature does not verify, its owner differs from the stored set's, or its `(key_epoch, epoch)` is lower than the stored one) or a key grant (kind 4: no Writer-Set stored, or the blob is not a grant v3 signed by the stored set's owner for the grantee); 413 too large (below); 500 reading client failed; 507 (reading client on) the account used up its share of the reading client (`SFS_READER_BYTES`) |
| GET | `/v1/ch/<id>/ring?from=N&wait=S&calls=C` | channel token; optional header `x-sfs-ring-id` (32 hex characters) | none | 200 entries; 410 gap (below); 400 query without `from`, or bad header; 429 the account already runs `SFS_RING_READERS_PER_ACCOUNT` reads |
| any | `/v1/ch/<id>/store/<route>` | channel token | per data route | the data route `/v1/<route>` of the reading client; 404 when the account's reading client is off; 507 a write, and the account used up its share |
| GET | `/v1/ch/<id>/replicas` | channel token | none | 200 `calls` u64 LE, then `n × (client id [16] ‖ len u8 ‖ note)`: the replicas that are there and answer others ("Part B"), none without a QUIC listener, and how often one of them came or had a new note.  A relay before 1.0.0-rc.3 answers 404 |
| PUT | `/v1/reader` | account token | one byte, 1 on or 0 off | 200 empty; 400 other body; 501 server without `SFS_READER_PATH`.  Switching off deletes the account's copy before the answer |
| GET | `/v1/reader` | account token | none | 200 the byte 0 (off), or the byte 1 and the id of the account's copy (16 bytes); 501 as above |

Channels, rings, nonces and channel tokens live in RAM.  A restart of the
relay empties them.  A credential update (`POST /v1/credential-update`) ends the
account's channel tokens and its other account tokens.  The former account-token data routes (`/v1/block`,
`/v1/record(s)`, `/v1/units`, …) answer 404.

## F-A3 Ring entry `SFr1`

| Offset | Length | Field |
|---|---|---|
| 0 | 4 | magic `SFr1` |
| 4 | 1 | kind |
| 5 | 16 | `client_id` (random id of the posting client) |
| 21 | … | body, by kind |

Kinds:

| Kind | Meaning |
|---|---|
| 1 | change with its blocks |
| 2 | change, blocks direct (n = 0; the blocks went to the reading client) |
| 3 | Writer-Set |
| 4 | key grant |

Body of kinds 1 and 2:

| Length | Field |
|---|---|
| 16 | `uuid` |
| 4 | `vv_len` u32 |
| `vv_len` | `vv` (`VersionVector::to_bytes`, the encoding of the header `x-sfs-vv`, there hex-encoded) |
| 4 | `rec_len` u32 |
| `rec_len` | `projection` (opaque record projection) |
| 4 | `n` u32 (kind 2: 0) |
| n × (4 + 8 + 4 + `len`) | `frag` u32 ‖ `version` u64 ‖ `len` u32 ‖ `framed_block` |

`framed_block` is `frame_block(suite, epoch, ct)` of `sfs-sync`, opaque to the
relay.

Body of kind 3: `len` u32 ‖ `blob` (the Writer-Set, signed by the owner,
not encrypted: owner key, container id, member keys, removed member keys, epoch
and key epoch in the clear).

Body of kind 4: `grantee` [32] (X25519 public key) ‖ `len` u32 ‖ `blob`.  The
blob is a key grant v3, 222 bytes, signed by the container's owner; its layout
is in [`format-versioning.md`](format-versioning.md) (section "Grant v3").

The relay parses the header.  For kind 2 it checks that the body decodes and
carries no blocks.  With the reading client on, it decodes every entry.

## F-A4 Ring limits

Defaults and ranges (`RingConfig`, environment variables in
[`ops/self-hosting.md`](../ops/self-hosting.md)):

| Limit | Variable | Default | Effect |
|---|---|---|---|
| Entries per ring | `SFS_RING_ENTRIES` | 65536 | the ring's oldest entry goes |
| Ring bytes per account | `SFS_RING_BYTES` | 256 MiB | all rings of the account together; the account's oldest entry goes |
| Share for kind 1 | `SFS_RING_DIRECT_PCT` | 25 | a kind-1 entry may be up to `min(pct % of SFS_RING_BYTES, 16 MiB)`; `16 MiB` is `MAX_BODY_BYTES` |
| Channels per account | `SFS_RING_CHANNELS_PER_ACCOUNT` | 16 | one more removes the account's least recently used channel; its clients answer 401, join again, read 410 and catch up over F7 |
| Ring bytes of the relay | `SFS_RING_TOTAL_BYTES` | 4 GiB | above, the oldest entry of the account holding the most bytes goes; nothing is refused |
| Channels of the relay | `SFS_RING_TOTAL_CHANNELS` | 1000000 | above, the least recently used channel of the relay goes, as below the limit per account |
| Life of an unused channel | `SFS_RING_IDLE_SECS` | 30 days | a channel nobody posted to, read from or joined for that long goes |
| Concurrent ring reads per account | `SFS_RING_READERS_PER_ACCOUNT` | 16 | one more answers 429 |

Every replica in `sfs-sync run --follow` or `sfsd --relay` holds one long poll
(up to 30 s) nearly all the time.  More than `SFS_RING_READERS_PER_ACCOUNT`
replicas of one account that follow at the same time get 429 on their reads:
their round fails, and they log in again after 10 s.  The limit counts reads of all
channels of the account.

The byte limits count every entry as its length plus 64 bytes of bookkeeping.
The 413 checks compare the bare entry length.

**413.**  A kind-1 entry over `direct_limit`, or any entry over `max_bytes`
(`SFS_RING_BYTES`), is refused.  The body of the 413 is the governing limit as
u64 LE (8 bytes): `direct_limit` for kind 1, else `max_bytes`.  The client
takes it only from a body of exactly 8 bytes; any other 413 (the server's body
limit, a proxy) is an I/O error.  The sender then uploads the blocks to the
reading client and posts the change as kind 2; without a reading client the
receiving replica reports a gap and catches up over F7.

## F-A5 Reading

`GET /v1/ch/<id>/ring?from=N&wait=S`.  Entries are numbered from 1.  `head`
is the number of the newest entry (0 for an empty ring), `tail` the number of
the oldest entry held.  `S` is at most 30 s; the relay waits that long for a
post when `from` lies above `head`, or until a replica comes ("Part B").  `C`,
optional, is the `calls` of the last list of replicas: with another number by now
the relay does not wait, so a replica that came in between is not missed.  The ring
has a random `ring_id` (16 bytes), new at every start of the relay.

200 answer:

| Length | Field |
|---|---|
| 16 | `ring_id` |
| 8 | `head` u64 |
| 4 | `count` u32 |
| `count` × (8 + 4 + `len`) | `seq` u64 ‖ `len` u32 ‖ entry |

- `from` above `head`: 200 with `count` 0 and the current `head`.
- Otherwise the entries from `from` on, at most 1024 entries and at most 8 MiB
  per answer, but at least one entry, so a reader always progresses.  A single
  entry over 8 MiB is delivered alone.  The client accepts an answer of up to
  16 MiB + 40 bytes.

410 answer (gap), when `from < tail` or when the header `x-sfs-ring-id` does
not match the ring's id:

| Length | Field |
|---|---|
| 16 | `ring_id` |
| 8 | `tail` u64 |
| 8 | `head` u64 |

After a 410 the client runs F7: against the reading client, then its cursor
stands on `head` (`RingClient::catch_up`), or against another replica, then it
takes that one's place (`RingClient::catch_up_from`).

## F-A6 Reading client

A server started with `SFS_READER_PATH` keeps a directory for the reading
client: per account that switched it on with `PUT /v1/reader` one copy, and in
it per channel one container (`EngineStore`, with `.blk` block log).  While it
is on:

- `POST …/ring` hands every entry to the reading client first; the entry goes
  into the ring only when that succeeded.
- `/v1/ch/<id>/store/…` serves the data routes below.  Data a channel had
  before the reading client was switched on are not taken over; the clients
  fill it over F7.
- The reading client holds no key.  It stores what the clients sealed.
- The account's copy takes at most `SFS_READER_BYTES`.  Past it, writes answer
  507; reads go on.  Switched off and on again the account has the room back.

**Copy id.**  Switching on draws a random id for the copy (16 bytes); switching
off deletes the copy.  `GET /v1/reader` answers the id.  A client that sees
another id than the one it noted before faces an empty copy, also when it never
saw the reading client off, and fills it over F7.

Ingest by kind:

| Kind | Ingest |
|---|---|
| 1 | `put_record(vv, projection)`, `put_block` per block, `set_vv(vv)` |
| 2 | `put_record(vv, projection)`, `set_vv(vv)`; the blocks came over the store routes |
| 3 | `put_writer_set`; the downgrade guard refuses a lower epoch, another owner and another container (409) |
| 4 | `put_key_grant(grantee, blob)`; only a grant v3 signed by the owner of the stored Writer-Set, for its container, and of no earlier key epoch than the set and the grant stored for the grantee; otherwise, or with none stored: 409, nothing is stored |

The reading client sets a version vector only when it holds all blocks of that
version.  A sender with the reading client on asks `have(uuid)` before
publishing a unit; if the answer differs from the vector it published last, it
uploads all blocks of the current version with `blocks-put` (write-once,
idempotent), otherwise only the changed ones.  A kind-2 entry is posted only
after `blocks-put` succeeded.

**Storage key.**  The reading client keys its data by
`ch-<hex(SHA-256("sfs.reader.v1" ‖ u32le(len(account)) ‖ account ‖ id))>`
(lowercase hex).  The account is the one of the channel token's binding, never
one from the path or body.  Two accounts with the same id share nothing.

**Data routes** (below `/v1/ch/<id>/store/`, channel token; the route is the
former `/v1/<route>`).  The byte frames of the batch and list routes
(`blocks-put`, `blocks-get`, `records`, `units`, `caps`, framed blobs) are
`frame_*` / `parse_*` in `crates/sfs-saas/src/wire.rs`.  Every route answers
401 and 429 as above; a route that takes a path parameter or a body answers 400
for a malformed one, and every route with a body larger than 16 MiB answers 413
(body text `body too large`, not the 8-byte limit of the ring post).

| Method | Route | Body | Answers |
|---|---|---|---|
| PUT | `block/<uuid>/<frag>/<version>` | framed block; header `x-sfs-overwrite: 1` overwrites | 200; 400 bad path; 413 |
| GET | `block/<uuid>/<frag>/<version>` | none | 200 block; 400; 404 |
| POST | `blocks-put` | block batch (`wire::frame_block_puts`) | 200; 400 bad batch; 413 |
| POST | `blocks-get` | key batch (`wire::frame_block_keys`) | 200 blobs in key order (`wire::frame_blobs`), empty for a missing block; 400; 413 |
| PUT | `record/<uuid>` | projection; header `x-sfs-vv` | 200; 400 bad uuid or missing header; 413 |
| GET | `records/<uuid>` | none | 200 framed blobs; 400 |
| GET | `records` | none | 200 framed uuids |
| GET | `have/<uuid>` | none | 200 version vector; 400 |
| PUT | `vv/<uuid>` | version vector | 200; 400 bad uuid or vector |
| GET | `units` | none | 200 framed `(uuid, vv)` list |
| PUT, GET | `caps` | ranked capability set | 200; 400 malformed on PUT |
| PUT | `sealed-epoch` | `u64` LE: no item of the store is sealed below this key epoch | 200, also for a lower value than the stored one, which stays; 400 not 8 bytes |
| GET | `sealed-epoch` | none | 200 `u64` LE, 0 when no replica has re-sealed the store |
| PUT | `writerset` | Writer-Set (signed, not encrypted) | 200; 409 when the blob does not open (signature), when its owner or its container differs from the stored one, or when its `(key_epoch, epoch)` is lower than the stored one; 413; 500 when the stored blob is corrupt |
| GET | `writerset` | none | 200; 404 |
| PUT | `keygrant/<grantee-hex>` | grant v3 | 200; 400 bad hex; 409 refused (no Writer-Set stored, not signed by its owner, for another container, or of an earlier key epoch); 413 |
| GET | `keygrant/<grantee-hex>` | none | 200; 400; 404 |

**Refused record or block.**  The reading client checks no record and no
block.  A P2P peer (`sfs-peer serve`), which answers the same routes below
`/v1/`, does: `record/<uuid>`, `block/…` and `blocks-put` answer 403, or 409
when it holds no key for the item's epoch, with a body that names the cause
(`wire::frame_refusal`; integers little-endian):

| Byte 0 | Status | Cause | Rest of the body |
|---|---|---|---|
| 1 | 409 | no key for the key epoch | `key_epoch u64`, `current u64` (the peer's) |
| 2 | 403 | record rejected (signature, decode, disagrees with its signed part) | `uuid [16]` |
| 3 | 403 | block does not match the MAC of its record | `uuid [16]`, `frag u32`, `version u64` |
| 4 | 403 | block does not open (suite, tag, length) | as 3 |

The client reports the item and goes on.  A batch stops at the refused block;
the client sends the unit's blocks one by one then.  A 403 or 409 without
such a body is an error of the call.

## F-A7 Existing data

The data keys of an old server container (`acct/*/vv|rec|wset|grant|caps`,
`.blk`) are not taken over.  The clients fill the reading client over F7.

## Re-key

The grant for a remaining member travels in the old channel (kind 4).  The
remaining member applies the new Writer-Set (kind 3), derives the new channel
from the new root key and joins it; `PullReport::channel_changed` signals it.
The new ring answers the old ring id with 410 and F7 follows.  A change the
member posted to the old ring after the owner's re-key reaches the new ring:
the member's `catch_up` does not count versions of the old ring as carried
(see "Client rules").

A removed member does not hold the new root key: it derives neither the new
channel id nor its secret.  Should it learn the id (the relay operator sees
it), `register` with another secret answers 409 in the account that
registered the channel; under another account it creates a separate, empty
channel.  It still holds the account's password or tokens, if the replicas
share one account: see `SECURITY-MODEL.md` section 4.

## Part B: replicas that meet

A replica that runs all the time (`sfs-sync run --follow`, `sfsd --relay`) is
there for the others while the account's reading client is off.  A single round
asks, and at its end it stays for up to 15 s when a replica that is there needs
F7, or 5 s after it posted a change without its blocks; meanwhile it reads the
list of replicas four times a second.  While one is connected to it, it stays for
up to 15 s after that one's last question.  Nothing is stored at the relay.

### Relay and client

QUIC to the UDP port of the relay's HTTP/3, ALPN `sfs-mediation/1`, the relay's
usual certificate.  A frame is `len u32 ‖ bytes`, at most 1024 bytes.  The client
opens a stream per question; the answer is a frame that begins with a status: 0
ok, 1 the token does not open the channel, 2 too many (requests, 64 clients or 8
passed streams per account), 3 the replica is not there, 4 malformed.

| Question | Bytes | Answer after the status |
|---|---|---|
| hello | `1 ‖ channel id [32] ‖ client id [16] ‖ serves u8 ‖ len u8 ‖ channel token ‖ len u8 ‖ note ‖ addresses` | nothing |
| reach | `2 ‖ client id [16]` | addresses of that replica, the one the relay sees first |
| through | `3 ‖ client id [16]` | nothing; the stream then leads to that replica |

Addresses: `n u8 ‖ n × (4 or 6 u8 ‖ ip ‖ port u16)`, at most 8.  The note (at
most 128 bytes) is the replica's standing (below) with the cursor 0; the relay
passes it on unread.  A client says hello first, again for a new note and every
60 s.  A later hello of the same client id in the channel takes the place of the
earlier one.  When a replica that answers others comes, or has a new note, the
ring reads that wait in the channel end with 200 and no entries: who waits looks
who is there.  A credential update ends the connections of the account.

For *reach* the relay sends the other replica a frame with the addresses of the
one that asks, on a unidirectional stream; both then send to each other from the
UDP socket they talk to the relay with.  For *through* it opens a bidirectional
stream to the other replica that begins with a frame holding the client id of
the one that asks, and passes the bytes on both ways.

### Between two replicas

TLS 1.3 with ALPN `sfs-replica/1`: over QUIC when the two meet directly within
3 s, else over the stream the relay passes on.  Both sides show the Ed25519 key
of the channel's replica seed as a raw public key (RFC 7250) and accept only
that one.  No resumption.  The one that connects asks, and only it takes
something.  Question and answer are frames as above, a question at most 1 MiB,
an answer at most 256 MiB.  An answer begins with 0, or with 1 and the text of
an error; a lone 2 says that the other replica is taking something itself, and
is asked again after 1 s (lower client id) or 4 s.

| Question | Bytes | Answer after the 0 |
|---|---|---|
| standing | `1` | `ring id [16] (0: none) ‖ cursor u64 ‖ base [16] ‖ f7_needed u8` |
| units | `2` | `n u32 ‖ n × (uuid [16] ‖ posted u8 ‖ vv)` |
| Writer-Set | `3` | nothing, or the sealed set |
| key grant | `4 ‖ grantee [32]` | nothing, or the sealed grant |
| records | `5 ‖ n u32 ‖ n × uuid [16]` | per unit `k u32 ‖ k × (len u32 ‖ record)` |
| blocks | `6 ‖ n u32 ‖ n × (uuid [16] ‖ frag u32 ‖ version u64)` | per block 0, or `1 ‖ len u32 ‖ framed block` |

### Place at the ring

The **base** is a random id for what a replica held in common with others when it
took its place at the ring.  A replica holds what the replicas of its base held
then, and what the entries up to its cursor carried, unless it needs F7.

- Off the ring (a gap, another ring), a replica runs F7 against one that has a
  place and takes over cursor, base and need.
- With an F7 need it runs F7 against one at the same ring without a need, then
  against those of its base that have one too.
- Without a need it runs F7 against one of another base.  Of two that can ask
  each other, the one with the higher base does; it takes the lower one.
- When none of the replicas that are there has a place at the ring (after a
  restart of the relay), one that ran F7 against all of them takes a place
  before the oldest entry held, with a new base.
- What the partner lacks under another base, and what the partner holds and has
  not posted, is posted with the next `publish`.

## Client rules

- **Rule 5 (v14).**  What a replica refuses is reported in
  `PullReport::skipped` and `SyncReport::skipped`; the round goes on.
- **Missing block.**  A block found nowhere is `SkipReason::BlockUnavailable { frag,
  version }`; the round goes on and F7 fetches it later.
- **Kind 2 not completed.**  A kind-2 entry without the reading client (its
  blocks lie there), or one whose block the reading client lacks, is
  `SkipReason::BlocksDirectUnavailable` (unit level without the reading
  client, `frag` and `version` set for a missing block) and needs F7.
- **Entry that does not decode.**  `SkipReason::EntryUndecodable` (nil
  uuid); the pull passes it over and needs F7.
- **Entry and record.**  The `uuid` of a change entry must be the unit of
  its record; else the entry is `SkipReason::RecordRejected` for the entry's
  `uuid`, its blocks are not taken.  The entry's `vv` is not used by the
  receiver: a unit counts as carried at the version vector of the imported
  record.
- **Own entries.**  An own entry whose number follows the cursor moves the cursor
  without a read.  So a publish of more than the ring holds does not take the
  replica off the ring.
- **F7 need.**  A pull that needs F7 sets a flag in the state file, written
  together with the cursor that passed the entry; it stays until a `catch_up`
  converges or applies a re-key, also over rounds and restarts.  While the flag
  is set, a round runs F7 against the reading client or, with it off, against
  the other replicas that are there; without any that helps it reports
  `f7_needed_without_partner`.  A follower goes on taking the ring's entries
  meanwhile; it pauses (10 s at most) only while it is off the ring, which the
  relay would tell it at once each time.  The same replicas are asked again
  after 10 s when one of them failed, and after 60 s when they did not have
  everything.
- **Reading client switched on.**  The state file keeps the state of the
  reading client last seen: off, on, or switched on and not yet caught up.
  When it goes from off to on (a new state file counts as off), F7 is needed
  once: it fills the reading client with what the replica holds.  So a new
  state file with the reading client on runs F7 before its first `publish`.
  This first `catch_up` counts no stored version and no published Writer-Set
  as carried: what the reading client did not hold before F7 is posted to the
  ring again.  Another replica may have run its own F7 against the reading
  client before this one filled it; its cursor stands at the head, and only a
  new entry reaches it.
- **Carried versions and the ring.**  `catch_up` counts a stored version as
  carried only when the state's `ring_id` is the ring's whose head it read.
  After a channel change (re-key) or a relay restart, every unit the F7
  partner did not hold before F7 is pending and is posted to the new ring.
- **Writer-Set refused.**  A 409 on the store route `writerset` (step
  0b) is `SkipReason::WriterSetRejected` with `refused_by_peer`; the round
  goes on.  A refused kind 3 on the ring (409) holds back every unit of that
  `publish` (`PublishReport::skipped` names the Writer-Set); the next
  `publish` tries again.  The units go out once the ring takes the set.  A
  reading client that holds a higher `(key_epoch, epoch)` refuses it until
  the replica took that set (pull or F7); one that holds a set of another
  owner as its anchor (`SECURITY-MODEL.md` section 4) refuses it for good,
  until the reading client is switched off.
- **401** on a ring route: one new join, then the request once more.  The
  store transport of the connection (`RelayConnection::store`) uses the new
  channel token from then on.  A 401 on a store route itself is an error of
  that call.
- **Re-key without identity.**  `sfs-sync` holds no identity and applies no
  re-key; an F7 that meets one, or a pull that meets its kind-3 entry
  (`PullReport::rekey_pending`), reports `rekey pending`, the replica stays at
  its key epoch, and F7 stays needed.
- State file of the ring client: `SFrs2`
  (`magic "SFrs2" | client_id [16] | ring_id [16] | cursor u64 | base [16]
  | ws_epoch u64 | n u32 | n × (uuid [16] | vv) | n_pending u32 | n_pending × uuid [16]
  | n_partial u32 | n_partial × uuid [16] | f7_needed u8 | reader u8
  | copy [16] | n_grant u32 | key_epoch u64 | grant [n_grant]`;
  `f7_needed` is 0 or 1, `reader` 0 off, 1 on, 2 switched on and not yet
  caught up; `copy`, the id of the reading client's copy, only with `reader` 1
  or 2; `key_epoch` and `grant`, a key grant received before its Writer-Set,
  only with `n_grant` above 0), written to a temporary file, synced and renamed.  A state file of
  another layout (never published) is refused.
- **Reading client switched on during a `publish`.**  The entries posted
  after the switch reach it, but a changed unit carries its changed blocks
  only, and one over the direct limit none.  The client keeps these units in
  its state (`partial`); the first `catch_up` after the switch posts them
  again with every block.
- **Name held by another unit.**  A change whose unit has no name here (an
  open name conflict) is imported with its blocks: the cursor passes the
  entry, and the ring may be the only place that holds them.

## What the relay sees

Channel id, channel secret, entry sizes and times, and the header of every
entry (magic, kind, `client_id`).  The bodies pass through it as well: unit
uuids, version vectors, fragment numbers and versions in the clear (kinds 1
and 2), the signed, unencrypted Writer-Set (kind 3: owner key, member keys,
removed member keys, epochs), and the grantee's X25519 key with the sealed
grant (kind 4).  It reads a kind-2 body in full to check that it carries no
blocks, and with the reading client on it decodes every entry.  It never
sees a root key or plaintext.  With the reading client on, sealed records,
blocks, version vectors, the Writer-Set, key grants and sizes lie at rest on
the server.  Of replicas that meet it sees client ids, addresses, their place at
the ring, who asks whom, when and how much; a stream it passes on is encrypted
between them.  Whoever holds a channel token, the operator included (it sees
the channel secret at `register`), can change what the reading client holds
(`SECURITY-MODEL.md` section 4).
