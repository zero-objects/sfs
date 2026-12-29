# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| the latest `1.0.0-rc.x` (now `1.0.0-rc.3`) | Yes — security fixes come with the next Release Candidate |
| earlier ones, `1.0.0-rc.1` and `1.0.0-rc.2` included | No — please upgrade; `CHANGELOG.md` names what is fixed |

Once `1.0.0` ships, the support window becomes "current minor" plus
"current minor − 1" with critical-only fixes for the previous minor.

## Scope and current posture

sfs has **not** had an independent cryptographic or security audit. It is a
developer preview and is **not intended for third-party data** until such an
audit and field operating time exist. `docs/SECURITY-MODEL.md` records the
threat model, per-component maturity, and the accepted at-rest limits.

The high-severity findings from internal review are fixed (test-key-gated
first-run path, header MAC, random GCM nonces, iterative trie DoS guard,
metadata GCM). Documented, accepted preview limits include: a kernel mount that
goes past `mount.sfs` does not see that `sfs-mount` has the same image open, and
two writers corrupt it (the other combinations are refused or safe); insider `sign_mode`
downgrade is an at-rest limit of the same class
as LUKS/dm-crypt; key zeroization is partial.

## Reporting a Vulnerability

**Do not open a public issue for security vulnerabilities.**

Report privately via one of:

- **GitHub Security Advisory** —
  <https://github.com/zero-objects/sfs/security/advisories/new>
  (preferred; private until coordinated disclosure)
- **Email** — `security@zero-objects.dev`

Please include:

- Affected crate(s) / component(s) and version(s)
- Reproduction steps or a proof-of-concept
- A CVSS 3.1 vector if you can compute one

We aim to acknowledge within a few business days and to coordinate a disclosure
timeline with you.
