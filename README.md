# sfs

A fragment-causal file-data graph with byte-exact superseding lineage — built
for agentic time and many machines. The file is the tip of the iceberg; the
graph is the substance beneath it; client-side-encrypted SaaS storage sits
behind that.

**S** = **S**ynced · **S**ecure · **S**ubstrate · fa**S**t · **S**ourcesave.

Aligned with the Zero-Principle — positioned as a graph-based tool, a substrate,
and a standalone product.

**Paper:** *sfs: A Fragment-Causal Filesystem Substrate for Agentic Time across
Machines, Encrypted SaaS, and WebAssembly* — preprint,
[doi:10.5281/zenodo.21472009](https://doi.org/10.5281/zenodo.21472009)
(CC BY 4.0). See [`CITATION.cff`](CITATION.cff) to cite this work.

**Repository and releases:** [github.com/zero-objects/sfs](https://github.com/zero-objects/sfs).
The published Rust packages carry the `zero-sfs-*` prefix for unambiguous
registry naming; binary and library names stay at `sfs-*` / `sfs_*` where
documented.

## Concept

→ [docs/DESIGN.md](docs/DESIGN.md) — the complete solution strategy with every
Decision Point (D-0..D-23).

## Status

**Release Candidate (1.0.0-rc.3).** The engine, sync/SaaS, NoSQL, mount adapter,
WASM bindings, and the native Linux kernel path are all implemented; their
verification levels, however, differ. The kernel driver is in `kernel/`
([docs/kernel-driver](docs/kernel-driver/06-architecture.md)) and takes the
current container format, v14. Hosted CI covers the portable Rust logic, the C
code of the driver against the Rust engine, and its build; it does not replace
loaded kernel modules, real FUSE / macFUSE / WinFsp mounts, or browser-WASM
tests; those run by hand before a release. **No external security audit** — not intended for
third-party data until an independent audit and field operating time exist.

**Security guarantees, threat model, format stability, maturity labels:** →
[docs/SECURITY-MODEL.md](docs/SECURITY-MODEL.md). In short:
engine/NoSQL/sync/SaaS = **beta**; mount, kernel, and WASM = **experimental**.
The mount supports files, directories, symlinks, hard links, nanosecond times,
statfs, write batching, as well as `user.*`, `security.*`, `trusted.*`, and
POSIX-ACL xattrs. Before rc.3 the kernel driver (also under KASAN), FUSE on Linux
(x86_64, arm64), WinFsp and the wasm build in Chrome and Firefox ran on real
systems. **Not tested: a mount with macFUSE** (it builds).

### What is built

- **Container and API:** identity- and version-addressed store, fixed-size chunking, MVCC versioning, double-buffered atomic header, self-describing format and scan recovery; small files and metadata share blocks.
- **Mount:** OS-agnostic FS adapter with FUSE / macFUSE and WinFsp
  bindings. The portable adapter logic runs in CI; real mounts remain an external
  release gate.
- **Kernel driver:** native Linux filesystem on a block device or a container file (`kernel/`), checked against the Rust engine.
- **Introspection and repair:** Unix tool suite (`sfs-info/ls/stat/log/cat/fsck`), human and `--json`.
- **Performance:** resolve cache, sparse extends, ARMv8 AES, in-place writes, opt-in async write path (WAL and crash recovery).
- **Sync:** version vectors with strain splits and block-granular auto-merge; peer to peer, or through a relay.
- **Relay (SaaS):** the server keeps accounts only and relays changes between the
  peers of a container (channels derived from the root key, a bounded ring per
  channel, `sfs-sync run|reader|status`, `sfsd --relay` for a container several
  programs share). An optional reading client lets a replica that fell out of the
  ring catch up; without it, replicas that run at the same time bring each other
  up to date, directly over QUIC or through the relay, encrypted between them.
  SRP-6a login (Nimbus/Thinbus wire-compatible), key recovery
  (recovery code and Shamir), TLS/h2/h3, rate limits, `/healthz` `/readyz`
  `/metrics`. Protocol: `docs/references/relay-protocol.md`.
- **Crypto:** client-side encryption of content and metadata, cipher-suite negotiation, crash-safe re-cipher, constant-time SRP (crypto-bigint), a checked-in `cargo-deny` policy.
- **Multi-user (D-12):** signatures per version, writer set with several identities, client-side key sharing, revocation and re-key.
- **NoSQL and WASM:** documents and key-value records on the engine; the engine in the browser.

### Crates

| Crate | Role |
|-------|------|
| `zero-sfs-core` | Engine: container, crypto, MVCC versioning, WAL, recovery, fsck |
| `zero-sfs-sync` | Sync model (version vectors, diff, strains, transport trait), ring client |
| `zero-sfs-saas` | Account service and relay (SRP, TLS/h2/h3, rate limit, channels and rings, optional reading client) + client transport |
| `zero-sfs-mount` | FUSE / WinFsp mount adapter |
| `zero-sfs-tools` | CLI tools (info/ls/stat/log/cat/fsck/sync/recovery) |
| `zero-sfs-ffi` | C-ABI surface |
| `zero-sfs-bench` | Benchmark / observability CLI |
| `zero-sfs-wasm` | WASM API for container and VFS access |
| `zero-sfs-nosql` | Document / key-value surface on the engine |
| `zero-sfs-cli` | Native `mkfs.sfs` / `mount.sfs` integration |

The engine and logic crates forbid `unsafe`; the boundary crates
`zero-sfs-ffi` (C-ABI) and `zero-sfs-cli` (libc syscalls for mount/mkfs) contain
encapsulated `unsafe`. `zero-sfs-core` is serde-free.

### Installing on Linux

```
sudo packaging/install.sh          # programs, udev rule, systemd units
sudo packaging/install.sh --dkms   # the same and the kernel module (needs dkms and the kernel headers)
sudo packaging/uninstall.sh
```

Run it again to update. With `--dkms` it takes older versions of the module out of
DKMS first; a loaded module stays in use until `rmmod sfs` or a restart. Update the
programs and the module together: a container in format v14 is refused by the
programs and the module of rc.2.

### Building for Windows from crates.io

Set `AWS_LC_SYS_NO_JITTER_ENTROPY=1` for the build, for example in PowerShell:

```
$env:AWS_LC_SYS_NO_JITTER_ENTROPY = "1"; cargo install zero-sfs-tools
```

The crypto library behind TLS then takes its random numbers from Windows and the
CPU. Its own jitter source can end a program at its start without a message. In
this repository `.cargo/config.toml` sets the variable for all systems.

### Self-hosting

→ [docs/ops/self-hosting.md](docs/ops/self-hosting.md) — operator reference (build, env vars, deploy modes, observability, backup/restore).

### Further references

- [docs/references/format-versioning.md](docs/references/format-versioning.md) — on-disk format versions & migration policy.
- [docs/PERF-METHODOLOGY.md](docs/PERF-METHODOLOGY.md) — measurement protocol.

### Open

An external security audit, direct connections between peers behind NAT, and a
test with macFUSE. The peer-to-peer transport and the **kernel FS driver** are
experimental; the driver is not part of the Linux kernel tree.
The **SQL surface (D-23) is dropped** — no fit at the FS layer.
