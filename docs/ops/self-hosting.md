# sfs-saas Self-Hosting Guide

Operator reference for evaluation and private deployments of the `sfs-saas`
developer preview. This is not a third-party production recommendation: the
cryptographic composition has not been independently audited.

---

## Build and run

```sh
# Build the server binary (requires --features server):
cargo build --release -p zero-sfs-saas --features server

# Or run directly from the workspace:
cargo run --release -p zero-sfs-saas --features server

# Client-only build (no server; suitable for CI or CLI-only use):
cargo build --release -p zero-sfs-saas --no-default-features
```

The compiled binary is `target/release/sfs-saas`.

---

## Required environment variables

All configuration is read from environment variables. Secrets **must** come from
environment variables or a secrets manager — never from command-line arguments
(argv is visible in `ps`, `/proc`, shell history, and system logs).

| Variable | Required | Default | Description |
|---|---|---|---|
| `SFS_BIND_ADDR` | **yes** | — | TCP socket to bind, e.g. `0.0.0.0:8443` |
| `SFS_CONTAINER_PATH` | **yes** | — | Path to the account container (`AccountStore`: SRP verifiers, wrapped keys, token table, reading-client switch); created if absent |
| `SFS_AT_REST_MODE` | **yes** | — | `none` or `aead` |
| `SFS_AT_REST_PASSPHRASE` | if `aead` | — | At-rest passphrase; from env only, never argv |
| `SFS_DEPLOY_MODE` | no | `behind-proxy` | `behind-proxy` or `in-server-tls` |
| `SFS_TLS_CERT_PATH` | if `in-server-tls` | — | Path to the PEM TLS certificate chain, the server's own certificate first |
| `SFS_TLS_KEY_PATH` | if `in-server-tls` | — | Path to PEM TLS private key |
| `SFS_TOKEN_TTL_SECS` | no | `3600` | Bearer token lifetime in seconds |
| `SFS_RATE_AUTH_PER_MIN` | no | `10` | Auth endpoint tokens/min per IP |
| `SFS_RATE_AUTH_BURST` | no | `20` | Auth endpoint burst capacity |
| `SFS_RATE_TXN_PER_MIN` | no | `6000` | Transport endpoint tokens/min per account |
| `SFS_RATE_TXN_BURST` | no | `2000` | Transport endpoint burst capacity |
| `SFS_METRICS` | no | `on` | `off` disables `GET /metrics` (404); `/healthz` + `/readyz` stay served |
| `SFS_TRUSTED_PROXIES` | no | (empty) | CIDR list (comma-separated) whose `X-Forwarded-For` is trusted for the real client IP |
| `SFS_TOKEN_PERSIST` | no | `on` | `off` keeps bearer tokens in memory only (no restart survival / durable revocation) |
| `SFS_RING_BYTES` | no | `268435456` (256 MiB) | Ring bytes per account (all rings of the account together), at least 1 MiB; also bounds one entry (413) |
| `SFS_RING_ENTRIES` | no | `65536` | Entries per ring, at least 16 |
| `SFS_RING_DIRECT_PCT` | no | `25` | Share of `SFS_RING_BYTES` one entry with blocks (kind 1) may take, 1..=100; further capped at 16 MiB |
| `SFS_RING_CHANNELS_PER_ACCOUNT` | no | `16` | Channels per account, 1..=1024; one more removes the least recently used one |
| `SFS_RING_TOTAL_BYTES` | no | `4294967296` (4 GiB) | Ring bytes of the whole relay, at least `SFS_RING_BYTES`; above it the oldest entry of the largest account is evicted |
| `SFS_RING_TOTAL_CHANNELS` | no | `1000000` | Channels of the whole relay, at least 1; one more removes the least recently used one |
| `SFS_RING_IDLE_SECS` | no | `2592000` (30 days) | A channel unused for that long is removed; at least 3600 |
| `SFS_RING_READERS_PER_ACCOUNT` | no | `16` | Concurrent ring reads per account, at least 1; one more answers 429 |
| `SFS_READER_PATH` | no | (unset) | Directory of the relay's reading client (created if missing), encrypted at rest like `SFS_CONTAINER_PATH`; unset: no reading client (`/v1/reader` answers 501) |
| `SFS_READER_BYTES` | no | `68719476736` (64 GiB) | Bytes one account's copy at the reading client may take, at least 64 MiB; writes past it answer 507 |
| `SFS_REGISTRATION` | no | `on` | `off` refuses new accounts (`/v1/register` answers 403); existing accounts are not affected |

`SFS_ENFORCE_WRITER_SIGNATURES` was removed in 1.0.0-rc.3: the server holds no
sync data and does not verify writer signatures (the clients do).  A server
started with it set refuses to start; unset it.  The values of the
`SFS_RING_*` variables are rejected at start-up when out of range.

## Relay and reading client

Since 1.0.0-rc.3 the server keeps accounts and relays ring entries between the
peers of a container (`/v1/ch/<hex64>/…`, protocol in
[`../references/relay-protocol.md`](../references/relay-protocol.md)).  Channels,
rings, nonces and channel tokens live in **RAM** and are empty after a restart;
clients then read 410 and catch up over F7.  The ring limits above bound the
RAM: the byte limits count 64 bytes of bookkeeping per entry on top of its
length, so `SFS_RING_TOTAL_BYTES` includes that flat amount.

With `SFS_READER_PATH` set, each account can switch the **reading client** on
(`sfs-sync reader on`).  It stores every entry its channels see (sealed
records, blocks, version vectors, Writer-Set, key grants) and serves them to
replicas that fall out of the ring.  It holds no key.  An account's copy takes
at most `SFS_READER_BYTES`; past it, writes answer 507 until the account
switches the reading client off and on again.  Switching it off
(`sfs-sync reader off`) deletes the copy.  The directory holds one
subdirectory per copy, named by a random id, and in it one container and block
log per channel, named by a hash of account and channel id.  Block versions
that newer ones replaced are not removed from a copy; switching off and on
starts a new one, which the replicas fill in their next rounds.
Without it, a replica that lost the ring catches up from another replica that
runs at the same time (next paragraph).

**Replicas that meet.**  While an account's reading client is off, its replicas
in `sfs-sync run --follow` or `sfsd --relay` keep a QUIC connection to the
relay, on the UDP port of its HTTP/3, and answer the other replicas of their
container.  The relay tells two replicas each other's addresses; where their
NATs do not let them meet it passes the stream on, at most 8 at once per
account, and keeps nothing of it.  An account can have 64 replicas connected.
A single `sfs-sync run` stays some seconds longer when one of them lacks what it
has.  There is nothing to configure except the open UDP port.  With
`SFS_DEPLOY_MODE=behind-proxy` the server has no QUIC and so no such connection:
switch the reading client on there.

**Replicas that follow.**  Every replica in `sfs-sync run --follow` or
`sfsd --relay` holds one long poll (up to 30 s) on the ring nearly all the time.
More than `SFS_RING_READERS_PER_ACCOUNT` (default 16) replicas of one account
that follow at the same time get 429 on their reads; their round fails and they
log in again after 10 s.  Raise the variable for accounts with more replicas.

**A container several programs use.**  `sfs-sync` opens the container for itself.
Where `sfsd` serves it, `sfsd --relay URL --account NAME` runs the same rounds
beside its clients; see `packaging/etc/sfs/sfsd.conf.example`.

**Revoking a member.**  The replicas of a container share one account, so a
removed member knows its password.  Change the account password at a
revocation (`/v1/credential-update`).  That ends every other session of the
account at once: its account tokens, its channel tokens and logins in
progress; the other replicas log in with the new password.  See
`../SECURITY-MODEL.md` section 4.

### Memory and concurrency

The server works within fixed limits, whatever clients send:

- **Handlers.**  Requests that use the stores run on threads of their own, 32
  at once and 8 per account; further ones wait.  A ring read that waits for
  entries takes no thread.  Channels of the reading client do not wait for each
  other.
- **Request bodies.**  One body is at most 16 MiB (413); without a valid token
  64 KiB (401; 413 on the login routes).  All bodies together take at most
  256 MiB (503).  A client that sends nothing for 30 s is given up (408).
- **Answers.**  All answers being sent take at most 256 MiB (503).  A client
  that takes nothing for 60 s is given up.
- **Logins in progress.**  At most 32 per account, where one more replaces the
  oldest, and 4096 in all (503); each lasts 60 s.
- **Rings.**  `SFS_RING_TOTAL_BYTES`, on top of the above.
- **Open files.**  At its start the server raises its limit on open files to
  65 536 (macOS: 10 240), or to the hard limit where that is lower, and logs it
  (`open_files`).  A connection takes one.  The reading client keeps up to 128
  channels open with two files each, never more than a quarter of the limit.

### Who may use the server

Anyone who reaches the server can register an account and, with
`SFS_READER_PATH` set, store up to `SFS_READER_BYTES` there; the number of
accounts and of open connections is not bounded.  For a known circle, set
`SFS_REGISTRATION=off` once the accounts exist, or let the proxy restrict
`/v1/register`.  Limit connections at the proxy or the firewall.  There has been
no external security audit.

---

## Observability (health checks + metrics)

Three unauthenticated, rate-limit-exempt endpoints support orchestration and
monitoring:

| Endpoint | Purpose |
|---|---|
| `GET /healthz` | Liveness — always `200 ok` while the process is up. |
| `GET /readyz` | Readiness — `200` when the store answers a probe read, `503` otherwise. |
| `GET /metrics` | Prometheus text (v0.0.4). Aggregate-only counters (see below). |

`/metrics` exposes **only service-wide aggregates** — `sfs_requests_total`,
`sfs_auth_failures_total`, `sfs_rate_limited_total`, `sfs_tokens_active`,
`sfs_uptime_seconds`, `sfs_build_info`. No per-account or per-IP value is ever
emitted (the blind server must not surface anything account-correlatable).

**Securing `/metrics`:** it carries no secrets, but in `behind-proxy` mode you
may still want to restrict it to your monitoring network at the proxy. Example
(Caddy): only allow `/metrics` from the metrics scraper, or set
`SFS_METRICS=off` and scrape a sidecar. `/healthz` and `/readyz` should stay
reachable by your orchestrator (k8s liveness/readiness probes).

## Real client IP behind a proxy

In `behind-proxy` mode the direct TCP peer is your reverse proxy, so per-IP auth
rate-limiting would bucket all clients under the proxy's IP. Set
`SFS_TRUSTED_PROXIES` to the proxy's address(es) as a CIDR list; the server then
reads the real client IP from `X-Forwarded-For`, taking the **rightmost entry
that is not itself a trusted proxy** (so spoofed left-most entries are ignored).

```sh
export SFS_TRUSTED_PROXIES="10.0.0.0/8,127.0.0.1/32"
```

Your proxy MUST set/append `X-Forwarded-For` with the real client IP (nginx:
`proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`; Caddy does this
by default). If `SFS_TRUSTED_PROXIES` is empty (the default) or the direct peer
is not in the list, the header is ignored and the direct peer IP is used —
so a client cannot spoof its IP by sending `X-Forwarded-For` directly.

## Token persistence & revocation

By default (`SFS_TOKEN_PERSIST=on`) bearer tokens are persisted to the account container (`SFS_CONTAINER_PATH`)
(as SHA-256 hashes — never the raw token; the tokens are 256-bit random, so a
plain hash is not dictionary-attackable) so that active sessions survive a
restart and a revoked/consumed token stays revoked across restarts. Set
`SFS_TOKEN_PERSIST=off` to keep tokens in memory only (all tokens are then
invalidated by a restart).

---

## Recommended deployment: behind-proxy (default)

This is the recommended mode for most evaluation/private deployments. The sfs-saas
binary binds a plain TCP socket; a reverse proxy (Caddy, nginx, Cloudflare
Tunnel, etc.) handles TLS termination and optionally ACME certificate renewal.

Example minimal **Caddyfile**:

```
sync.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

Example minimal **nginx** snippet:

```nginx
server {
    listen 443 ssl http2;
    server_name sync.example.com;

    ssl_certificate     /etc/ssl/certs/sync.example.com.pem;
    ssl_certificate_key /etc/ssl/private/sync.example.com.key;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }
}
```

Corresponding environment for sfs-saas:

```sh
export SFS_BIND_ADDR=127.0.0.1:8080
export SFS_DEPLOY_MODE=behind-proxy   # or omit — this is the default
export SFS_CONTAINER_PATH=/var/lib/sfs/server.sfs
export SFS_AT_REST_MODE=aead
export SFS_AT_REST_PASSPHRASE="$(cat /run/secrets/sfs_at_rest_passphrase)"
export SFS_TOKEN_TTL_SECS=3600
```

> **Note:** HTTP/3 (QUIC) is only available in `in-server-tls` / direct-mode.
> The server listens on the UDP port of the same number for it; open both.
> If you need HTTP/3, use `SFS_DEPLOY_MODE=in-server-tls` and supply the cert
> and key directly, or handle QUIC offload via a QUIC-capable proxy.

---

## In-server TLS mode

Use this if you want the binary to terminate TLS itself (e.g. edge deployments
without a proxy, or when HTTP/3 / QUIC is required):

```sh
export SFS_BIND_ADDR=0.0.0.0:8443
export SFS_DEPLOY_MODE=in-server-tls
export SFS_TLS_CERT_PATH=/etc/ssl/certs/sync.example.com.pem
export SFS_TLS_KEY_PATH=/etc/ssl/private/sync.example.com.key
export SFS_CONTAINER_PATH=/var/lib/sfs/server.sfs
export SFS_AT_REST_MODE=aead
export SFS_AT_REST_PASSPHRASE="$(cat /run/secrets/sfs_at_rest_passphrase)"
```

---

## At-rest encryption

| Mode | Protection | When to use |
|---|---|---|
| `aead` | AES-256-GCM; key derived from `SFS_AT_REST_PASSPHRASE` via Argon2id | Recommended whenever the container itself must be encrypted |
| `none` | No encryption; relies on OS-level encryption (LUKS, FileVault) or environment trust | Development or when disk is already encrypted |

**What `aead` protects:** stolen drives, cloud-snapshot leaks, offline attacks on
the container file. An attacker with only the file and no passphrase cannot read
any content.

**What `aead` does not protect:** a compromise of the running process (the derived
key lives in memory). In-flight data is still protected by TLS independently.

**Client-side confidentiality boundary:** at-rest encryption is orthogonal to
client-side content encryption. The server **never** holds user plaintext keys.
Data in the reading client's containers is user-encrypted opaque blobs; the at-rest key
adds a second layer at the storage-engine level only. Account, size, timing, and
access-pattern metadata remain visible.

**Passphrase source:** always supply `SFS_AT_REST_PASSPHRASE` from a secrets
manager or `$(cat /run/secrets/…)`. Never pass it on the command line.

---

## Backup and restore

The persistent server state is the **account container** `SFS_CONTAINER_PATH`
and, when `SFS_READER_PATH` is set, the **reading client's directory**.  Back
up both from the same moment: the account container names the copy each account
uses.  The relay's channels and rings are not
persistent and need no backup.

### Backup

```sh
# Clean-shutdown backup (preferred):
systemctl stop sfs-saas
cp /var/lib/sfs/server.sfs /backups/server-$(date +%Y%m%d-%H%M%S).sfs
# with SFS_READER_PATH=/var/lib/sfs/reader:
cp -a /var/lib/sfs/reader /backups/reader-$(date +%Y%m%d-%H%M%S)
systemctl start sfs-saas
```

Do **not** copy the active files byte-by-byte while the server is writing it. A
plain `cp` can observe different moments of the file and is not guaranteed to be
a coherent crash image. For a live backup, quiesce/checkpoint the service and
take one atomic filesystem/block snapshot (for example LVM, ZFS or btrfs), then
copy from that immutable snapshot. Otherwise use the clean-shutdown procedure.

### Restore

```sh
systemctl stop sfs-saas
cp /backups/server-20260101-120000.sfs /var/lib/sfs/server.sfs
# and, if used, the reading client's directory of the same backup:
rm -rf /var/lib/sfs/reader
cp -a /backups/reader-20260101-120000 /var/lib/sfs/reader
systemctl start sfs-saas
```

No special recovery tooling is needed.

### Client-side encryption note

The account container holds SRP verifiers, wrapped root keys and the hashed
token table; the reading client's containers hold only ciphertext blocks and
opaque encrypted blobs. The server never has user plaintexts or private keys. A
full backup does not expose content to the operator; object sizes and storage
layout remain observable metadata. Restoring an old copy of the reading client
loses entries newer than the backup; the clients do not notice by themselves:
switch the reading client off and on (`sfs-sync reader off`, `sfs-sync reader
on`), and they fill a new copy.

---

## Graceful shutdown

The binary handles SIGTERM and SIGINT (Ctrl-C). On receipt it:

1. Stops accepting new connections.
2. Calls `AppState::checkpoint` on the account container and, if present, the
   open containers of the reading client.  Every write was durable before its
   answer already.
3. Exits cleanly.

This means a `systemctl stop` or `kill -TERM` produces a fully checkpointed
container with no recovery needed on the next start.

---

## Logging

The binary uses `tracing` fields rendered in human-readable text. It does not
currently expose a JSON log mode. Log level is controlled by `RUST_LOG`:

```sh
export RUST_LOG=info   # recommended default
export RUST_LOG=debug  # verbose; includes request tracing
```

The at-rest passphrase is **always redacted** in log output (the `AtRest::Debug`
impl prints `[REDACTED]`).
