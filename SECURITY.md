# Security Policy 🔒

The ZyraCrypt maintainers take security seriously. This document explains how
to report vulnerabilities and how we handle them.

## Supported versions

| Version | Supported |
|---|---|
| 2.1.x (latest release) | ✅ actively supported |
| < 2.1.0 | ❌ not supported — upgrade |

Keep an eye on [CHANGELOG.md](CHANGELOG.md) and update promptly when a new
release comes out.

## Reporting a vulnerability

**Do NOT open a public GitHub issue for a security problem.**

1. Use GitHub's **private vulnerability reporting**: go to the
   [Security tab](https://github.com/Alqudimi/ZyraCrypt/security) and click
   *"Report a vulnerability"* — this is the preferred and fastest channel.
2. Alternatively, email **abodx1234freey@gmail.com** with `[SECURITY]` in
   the subject line.

Please include: affected version, minimal reproduction (code/commands),
impact assessment, and any suggested fix. You will receive an acknowledgement
within 72 hours.

## Scope

In scope: the ZyraCrypt code in this repository (library, CLI, workflows).
Out of scope: vulnerabilities in the underlying `cryptography` / `pynacl`
libraries themselves (report those upstream), and issues caused by users
ignoring documented warnings.

## Our cryptographic commitments

- Low-level primitives come exclusively from the audited `cryptography` and
  `pynacl` projects; we never hand-roll ciphers, hashes, or KDFs.
- All encryption is authenticated (AES-GCM / ChaCha20-Poly1305).
- Salt and nonce are freshly generated for every single message.
- Password-based keys are derived with memory-hard KDFs (scrypt / Argon2id).
- Tampering raises an exception — it is never silently decrypted.

## Disclosure timeline

1. Report received → acknowledgement within 72 hours.
2. Validation & fix (target: 14 days for critical issues).
3. Coordinated release + CHANGELOG entry + (optionally) a GitHub Security
   Advisory, crediting the reporter unless they prefer anonymity.
