# Security Policy

## Supported versions

Security fixes are applied to the latest published release on npm (`encloom`).

## Reporting a vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Prefer one of:

1. [GitHub Security Advisories](https://github.com/alejandrorodrom/encloom/security/advisories/new) (private report), or
2. Contact the maintainer via [GitHub Sponsors / profile](https://github.com/alejandrorodrom) if advisories are unavailable.

Include:

- Affected package version
- Steps to reproduce
- Impact assessment (if known)

You should receive an acknowledgement when possible. Please give reasonable time for a fix before public disclosure.

## Scope

**encloom** is a cryptographic toolkit for application developers. Treat keys, nonces, and plaintext as sensitive: do not log secrets, and follow current guidance for algorithms and parameter sizes you choose to use.

`@noble/post-quantum` **0.8.2** (ML-KEM, ML-DSA, the HPKE hybrid KEM) is pre-1.0 and **has not been independently audited**. JavaScript does not guarantee constant-time execution or reliable zeroization of secrets. See the README post-quantum warnings for the same constraints.
