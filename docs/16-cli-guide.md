# 16. CLI Guide — the `zyracrypt` command

> 🌐 Arabic translation: [16-cli-guide-ar.md](16-cli-guide-ar.md) — this
> English file remains the source of truth.

The `zyracrypt` command-line interface ships with the package — nothing extra
to install. It lets you encrypt, decrypt, generate keys and passwords, hash
files, and inspect your installation without writing any Python.

**Prerequisite:** `pip install zyracrypt` (Python 3.10+). Verify with:

```console
$ zyracrypt --version
zyracrypt 2.9.0
```

---

## Table of contents

1. [Global conventions](#global-conventions)
2. [encrypt — encrypt a file](#encrypt--encrypt-a-file)
3. [decrypt — decrypt a file](#decrypt--decrypt-a-file)
4. [encrypt-text / decrypt-text](#encrypt-text--decrypt-text)
5. [keygen — generate a key](#keygen--generate-a-key)
6. [generate-password](#generate-password)
7. [Hybrid signing — hybrid-keygen / sign / verify](#hybrid-signing--hybrid-keygen-sign-verify)
8. [hash — file digests](#hash--file-digests)
9. [benchmark — cipher throughput](#benchmark--cipher-throughput)
10. [info — capabilities](#info--capabilities)
11. [doctor — environment diagnostics](#doctor--environment-diagnostics)
12. [Exit codes](#exit-codes)
13. [Scripting recipes](#scripting-recipes)
14. [Troubleshooting the CLI](#troubleshooting-the-cli)

---

## Global conventions

- **Passwords:** pass with `-p/--password` (quoted!), pipe it on stdin with
  `--password-stdin`, or omit both — the CLI then prompts with hidden input
  (never echo passwords into shell history).
- **File encryption output:** default `<name>.zc`; customize with `--out/-o`.
- **Text encryption output:** base64 on stdout — safe to paste into configs.
- **Nothing is deleted:** encryption leaves the original file untouched.

## encrypt — encrypt a file

```console
$ zyracrypt encrypt secret.pdf -p "my strong password"
Encrypted -> secret.pdf.zc
```

| Option | Meaning | Default |
|---|---|---|
| `file` | path to the file to encrypt | required |
| `-p, --password` | password (or prompt) | prompt |
| `--password-stdin` | read the password from the first stdin line | off |
| `-o, --out` | output path | `<file>.zc` |

The `.zc` container is AES-256-GCM ciphertext with a random scrypt salt and
nonce — see the [SimpleCrypt guide](17-simplecrypt-guide.md) for the exact
byte layout.

### Password input modes (and why `--password-stdin` exists)

`-p` is convenient but the password ends up in your shell history and in the
process list (`ps aux` shows it to every user on the machine). Three safe
alternatives, in order of preference:

```console
# 1. Interactive prompt (hidden input, requires a terminal)
$ zyracrypt encrypt secret.pdf
Password: ********

# 2. Pipe the password on stdin — works without a terminal (scripts, CI)
$ printf 'my strong password\n' | zyracrypt encrypt secret.pdf --password-stdin
Encrypted -> secret.pdf.zc

# 3. Read it from a variable without printing it in the command line
$ zyracrypt encrypt secret.pdf --password-stdin < "$PW_FILE"
```

`--password-stdin` uses only the **first line** of stdin (trailing CR/LF is
stripped, the rest is ignored) and cannot be combined with `-p` — doing so
is a usage error (exit code 2), as is feeding it an empty line.

## decrypt — decrypt a file

```console
$ zyracrypt decrypt secret.pdf.zc -p "my strong password"
Decrypted -> secret.pdf
```

Default output: the input name minus `.zc` (or `+ .decrypted` if there is no
suffix). A wrong password fails with exit code 1 — data is never guessed.

## encrypt-text / decrypt-text

```console
$ BLOB=$(zyracrypt encrypt-text "hello" -p "pw")
$ echo "$BLOB"
WkMxAQIcK0f...base64...
$ zyracrypt decrypt-text "$BLOB" -p "pw"
hello
```

## keygen — generate a key

```console
$ zyracrypt keygen                    # 32 bytes, hex
9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08
$ zyracrypt keygen --bytes 16 --base64
y5C8h1l2P9q0R3s6T9w2Z5A8==
```

## generate-password

```console
$ zyracrypt generate-password --length 32
mSsjvsD_G1VqclSly6p8T7w2xZ4n6r8v
```

Characters come from a URL-safe alphabet (A–Z a–z 0–9 `-` `_`), so the
password is safe in URLs and most config files.

## Hybrid signing — `hybrid-keygen`, `sign`, `verify`

Since 2.12.0 the signing-keypair persistence API makes hybrid signatures
(classical ECDSA + post-quantum ML-DSA) usable end to end from the terminal.
The private half lives in a passphrase-encrypted bundle (mode 0600,
AES-256-GCM under an scrypt-derived key, tightened to 0600 on overwrite
too); the public half goes into a JSON document you share with verifiers.
A real post-quantum backend IS required: without liboqs/pqcrypto/quantcrypt
the engine refuses to start — fail-closed by design, because a "hybrid"
signature with a placeholder PQ side would silently be classical-only —
and every hybrid command exits 1 with one actionable error line naming the
install path (`pip install "zyracrypt[pqc]"`, which on Linux also pulls in
quantcrypt and its self-contained PQ wheels, or `pip install quantcrypt`
directly). Earlier revisions of this guide claimed a degraded
`backend: fallback` mode that worked without any backend; that claim
contradicted the engine's fail-closed constructor and was corrected in the
2026-12-28 testing & quality round.

### hybrid-keygen

```console
$ zyracrypt hybrid-keygen --bundle signer.zck -p "key passphrase"
Signing keypair bundle -> signer.zck (encrypted, mode 0600)
Public keys document -> signer.zck.pub.json (share this with verifiers)
Security level: 128 | classical: ECDSA-P256 | PQ: ML-DSA-87 | backend: quantcrypt
```

| Option | Meaning |
|---|---|
| `--level {128,192,256}` | security level in bits (default 128 — picks the ECDSA curve P-256/P-384/P-521) |
| `--bundle PATH` | encrypted keypair bundle output (default `signer.zck`) |
| `--public-out PATH` | public-keys JSON output (default `<bundle>.pub.json`) |
| `--json` | print a machine-readable summary object (bundle, public document, level, algorithms, backend) instead of the three human lines |
| password options | the same `-p` / `--password-stdin` / prompt contract as the encryption commands |

With `--json` the same command prints exactly this shape (errors stay exit
1 and emit `{"error": "..."}` on stderr):

```json
{
  "bundle": "signer.zck",
  "public_keys": "signer.zck.pub.json",
  "level": 128,
  "classical": "ECDSA-P256",
  "pq": "ML-DSA-87",
  "backend": "pqcrypto"
}
```

### sign

```console
$ zyracrypt sign report.pdf --bundle signer.zck -p "key passphrase"
Signed 'report.pdf' -> report.pdf.sig.json
```

`--sig` overrides the default signature-document path. The document embeds
the file name, size and SHA-256 digest for human inspection — but
verification always runs over the **actual file bytes**, so renaming or
moving the file is harmless while modifying it is not. ECDSA signatures are
randomized: signing the same file twice yields two different, both-valid
documents.

With `--json` the success line is replaced by a structured summary (same
exit code 0; errors emit `{"error": "..."}` on stderr with exit 1):

```json
{
  "signed": "report.pdf",
  "signature_document": "report.pdf.sig.json",
  "size": 29,
  "sha256": "338b10d81e0957497f20ff3d5b17a3fd5f4b10b6eb1e9f359e1ae3c9d6d6e9ea"
}
```

### The signature document (`<file>.sig.json`)

A self-describing JSON document. Field map (verified against 2.13.0 output):

| Field | Meaning |
|---|---|
| `format` | literal `"zyracrypt-hybrid-signature"` — identifies the document type |
| `version` | document format version (currently `1`) |
| `file` | the signer's view of the file name — **basename only, never a full path** |
| `size` | signed payload size in bytes |
| `sha256` | SHA-256 digest of the exact bytes signed, for human inspection |
| `signatures.classical` | base64 ECDSA signature over the file bytes |
| `signatures.pq` | base64 ML-DSA signature over the file bytes |
| `signatures.algorithm_info` | what actually signed: `classical`, `pq` and `library` names |

Two properties follow from this design. The document carries only public
material — sharing it leaks nothing beyond what the public-keys document
already exposes, and the `algorithm_info` block is informational only
(verification never steers by it). And the embedded name/size/digest are
for human inspection, not trust: `verify` re-derives everything from the
actual bytes, so a renamed file still verifies while any byte flip in the
file does not. The PQ signature dominates the size — at level 128 a
signature document is roughly 6.5 KB regardless of how small the signed
file is, and the public-keys document is around 3.7 KB.

### verify

```console
$ zyracrypt verify report.pdf --public signer.zck.pub.json
VALID — hybrid signature over 'report.pdf' verifies
$ echo $?
0

$ zyracrypt verify tampered.pdf --public signer.zck.pub.json
INVALID — hybrid signature over 'tampered.pdf' does not verify
$ echo $?
1
```

`--public` is required (usage error `2` when missing); `--sig` overrides
the default path. Verification is fail-closed: a modified file, a tampered
or malformed signature document, a foreign public key and missing files all
report `INVALID` or `Error` with exit `1` — never a traceback and never a
false VALID. The same fail-closed behavior applies when no post-quantum
backend is installed: every hybrid command (`hybrid-keygen`, `sign`,
`verify`) exits `1` with `Error: no post-quantum backend available ...` on
stderr — with `--json`, `verify` still prints its verdict object on stdout
(`{"valid": false, "error": ...}`) and the other two print
`{"error": ...}` on stderr — and never a bare `RuntimeError` traceback.
Install the backend with `pip install "zyracrypt[pqc]"` (Linux includes the
quantcrypt wheel) or `pip install quantcrypt`.

### Machine-readable verdict — `verify --json`

`--json` replaces the human verdict with a single JSON object on stdout for
EVERY outcome, while the exit codes stay exactly as documented (0 valid,
1 invalid/error, 2 usage). Scripts can parse one channel and still key on
the exit code:

```console
$ zyracrypt verify report.pdf --public signer.zck.pub.json --json
{
  "valid": true,
  "file": "report.pdf",
  "size": 29,
  "sha256": "338b10d8...",
  "algorithm": {
    "classical": "ECDSA-P256",
    "library": "pqcrypto",
    "pq": "ML-DSA-87"
  },
  "sig_document": "report.pdf.sig.json"
}
$ echo $?
0
```

A tampered file (or any other fail-closed outcome — foreign key, malformed
or missing documents, unreadable input) prints `valid: false` with the
details and exits 1:

```console
$ zyracrypt verify tampered.pdf --public signer.zck.pub.json --json
{
  "valid": false,
  "file": "tampered.pdf",
  "sha256": "e2d96db6...",
  "recorded_sha256": "63445948...",
  "reason": "file does not match the digest recorded in the signature document"
}
$ echo $?
1
```

`recorded_sha256` appears only on the digest-mismatch outcome; signature
check failures carry `reason` only, and structural errors (unreadable file,
malformed JSON, missing documents) carry `error`. The `algorithm` block is
copied from the signature document for display and is never used to decide
the verdict — verification always re-derives everything from the actual
bytes.

**Script recipe** — verify before processing, abort on failure:

```console
$ zyracrypt verify "$artifact" --public "$pubkey" \
    || { echo "signature invalid, aborting" >&2; exit 1; }
```

**Script recipe** — the same gate, machine-readable:

```console
$ zyracrypt verify "$artifact" --public "$pubkey" --json \
    | jq -e '.valid == true' >/dev/null \
    || { echo "signature invalid, aborting" >&2; exit 1; }
```

## hash — file digests

```console
$ zyracrypt hash data.bin                       # sha256
$ zyracrypt hash data.bin --algo sha512
$ zyracrypt hash data.bin --algo blake2b
```

Algorithms: `sha256 sha512 sha384 sha1 md5 blake2b blake2s`. Output format is
the classic `shasum` style: `digest  filename`.

## info — capabilities

```console
$ zyracrypt info
ZyraCrypt v2.2.0
  Python         : 3.12.16
  cryptography   : 51.0.0
  Encryption     : AES-256-GCM, ChaCha20-Poly1305, RSA, ECDSA, ECDH
  KDFs           : scrypt, Argon2id, PBKDF2
  PQC (optional) : Kyber KEM, Dilithium signatures
  ...
```

Use it in bug reports — it contains exactly what maintainers ask for.

## benchmark — cipher throughput

Measures real AES-256-GCM vs ChaCha20-Poly1305 throughput **on your
machine**: it encrypts and decrypts a random buffer of `--size` bytes
`--iterations` times per algorithm (a fresh nonce per operation, and the
round trip is verified before timing starts).

```console
$ zyracrypt benchmark --size 65536 --iterations 200
ZyraCrypt benchmark — 65536-byte buffer, 200 iterations, fresh nonce per operation
algorithm               enc ms/op    dec ms/op    enc MiB/s    dec MiB/s
------------------------------------------------------------------------
AES-256-GCM                 0.015        0.015       4123.5       4173.5
ChaCha20-Poly1305           0.023        0.024       2703.9       2638.6
```

The numbers above come from a real run on the maintainer's build host;
yours will differ. Options:

| Option | Default | Meaning |
|---|---|---|
| `--size` | `65536` | buffer size in bytes per operation (max 1 GiB) |
| `--iterations` | `200` | encrypt/decrypt cycles per algorithm (max 1000000) |
| `--json` | off | print a machine-readable JSON report instead of the table |

Invalid usage (`--size 0`, `--iterations -1`, oversized values) exits with
code `2` and an explanatory message on stderr.

```console
$ zyracrypt benchmark --size 1048576 --iterations 50 --json
{
  "buffer_bytes": 1048576,
  "iterations": 50,
  "results": {
    "AES-256-GCM": {
      "encrypt_ms": 0.2125,
      "decrypt_ms": 0.2009,
      "encrypt_mib_s": 4705.6,
      "decrypt_mib_s": 4977.6
    },
    "ChaCha20-Poly1305": {
      "encrypt_ms": 0.3153,
      "decrypt_ms": 0.3310,
      "encrypt_mib_s": 3171.5,
      "decrypt_mib_s": 3020.9
    }
  }
}
```

Use it to pick the faster cipher for bulk data **after** security
requirements are satisfied — both are authenticated, high-security
constructions. See docs/15 for the full performance discussion.

## doctor — environment diagnostics

The full health check of the installation: versions (Python, `zyracrypt`,
`cryptography`, the OpenSSL backend and every hard dependency), the optional
backends (liboqs PQC and the `api`/`database`/`email`/`stego` extras — the
last one covers the optional pillow dependency used by LSB steganography)
and **real self-tests** — AES-256-GCM and ChaCha20-Poly1305 round trips, an
ECDSA P-256 sign/verify and a complete `SimpleCrypt` password round trip.

```console
$ zyracrypt doctor
ZyraCrypt doctor — environment diagnostics
  zyracrypt       : 2.9.0
  Python          : 3.12.16 (CPython, supported)
  platform        : Linux-5.10.134-013.15.kangaroo.al8.x86_64-x86_64-with-glibc2.41
  cryptography    : 51.0.1
  pynacl          : 1.6.2
  argon2-cffi     : 25.1.0
  defusedxml      : 0.7.1
  OpenSSL backend : OpenSSL 4.1.1 1 Dec 2026
  liboqs (PQC)    : not installed (optional extra: pip install zyracrypt[pqc])
  extras          : api yes | database yes | email yes | stego yes
Self-tests
  aes-256-gcm              ok
  chacha20-poly1305        ok
  ecc-sign-verify          ok
  simplecrypt-round-trip   ok
Status: OK
```

Missing *optional* components are reported but never fail the command; any
failing **core** check (a self-test, an unsupported Python version, a
missing hard dependency) is listed under `Problems`, printed as
`FAIL — failed: ...` in the self-test table and flips the status to
`ERROR`. Options:

| Option | Meaning |
|---|---|
| `--json` | print the machine-readable report (the same dict as `zyracrypt.doctor.collect_diagnostics()`) instead of the formatted text |

Exit codes: `0` when every core check passed (`Status: OK`), `1` when a
core check failed (`Status: ERROR`). Include the report in bug reports and
use it as an install smoke test — the scripting section shows a CI gate
built on it.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | success |
| `1` | operational error (wrong password, corrupted input, missing file, failed `doctor` check) |
| `2` | usage error (unknown command/option — argparse) |

## Scripting recipes

**Encrypt then shred the original (best-effort) on Linux:**

```bash
zyracrypt encrypt "$1" -p "$PW" && shred -u "$1"
```

**Encrypt a whole folder:**

```bash
for f in ./private/*; do zyracrypt encrypt "$f" -p "$PW"; done
```

**Compare files by hash from a script:**

```bash
zyracrypt hash "$1" | cut -d' ' -f1
```

**Password from an environment variable (avoid prompts in CI):**

```bash
zyracrypt encrypt db.dump -p "$ZC_PASSWORD"
```

**Fail a CI job when the installed ZyraCrypt is unhealthy:**

```bash
zyracrypt doctor --json | jq -e '.status == "ok"' >/dev/null
```

The JSON report is exactly the dict returned by
`zyracrypt.doctor.collect_diagnostics()`, so scripts can inspect
`self_tests`, `problems` and `warnings` directly.

**Gate a deployment on a verified signature (JSON verdict):**

```bash
zyracrypt verify "$artifact" --public "$pubkey" --json \
  | jq -e '.valid == true' >/dev/null \
  || { echo "artifact signature invalid" >&2; exit 1; }
```

## Troubleshooting the CLI

| Symptom | Cause → fix |
|---|---|
| `command not found: zyracrypt` | Package not installed in this interpreter → `pip install zyracrypt`, or use `python -m zyracrypt.cli` |
| `WrongPasswordError` message | Wrong password, or file was modified after encryption |
| `CorruptedDataError: not a ZC1 container` | Input is not ZyraCrypt output (or was transferred as text and mangled — always move `.zc` files in binary mode) |
| `Error: no such file` | Path typo — check with `ls` |

More in [12-troubleshooting.md](12-troubleshooting.md).

---

Next: [17-simplecrypt-guide.md](17-simplecrypt-guide.md) — the easy Python
API behind the CLI.
