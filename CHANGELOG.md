# Changelog

All notable changes to ZyraCrypt are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.14.3] — 2026-12-31

### Fixed
- **Fail-closed hardening of the `data_protection` and `specialized_security`
  surfaces** (development round, 2026-12-30 06:00; found by a deep
  adversarial audit of the two least-recently-touched subpackages — every
  finding reproduced at runtime before fixing):
  - `DataProtectionManager` no longer treats an explicit empty obfuscation
    key (`b""`) as "no key". `if obfuscation_key:` made `b""` silently skip
    the XOR layer (fail-open) exactly where its own `DataObfuscationUnit`
    refuses the same input with a documented `ValueError` — a caller doing
    `os.environ.get("OBF_KEY", "").encode()` got plaintext-identical
    "protected" data with no error. `None` still means "skip obfuscation";
    `b""` now raises the unit's documented `ValueError` on both
    `prepare_data_for_encryption` and `restore_data_after_decryption`.
  - `restore_data_after_decryption` re-raises the raw `zlib.error` of the
    decompression step as a documented `ValueError` ("wrong obfuscation key
    or corrupted data") on both the obfuscated and the plain path — a wrong
    XOR key used to leak raw compression internals as an undocumented
    exception type.
  - `FileEncryptionManager._unpack_field` now guards the
    truncated-length-prefix case *before* `struct.unpack_from` runs, so a
    container shorter than the minimum raises the documented `ValueError`
    instead of a raw `struct.error` (which is NOT a `ValueError` subclass —
    callers catching `ValueError` per the docs crashed cryptically). The
    docs promised this contract since 2.8.0; the code finally honors it for
    every malformed framing, not just over-long fields.
  - `SecureDeletionUnit.dod_5220_22_m_erase` stops swallowing the `OSError`
    of the final unlink: a permission failure after the three overwrite
    passes used to be logged and swallowed, reporting success while the
    file still existed on disk — a fail-open in a security tool. The
    `OSError` now propagates (fail-closed); the diagnostics-hygiene contract
    (nothing on stdout/stderr) is unchanged, and the docs/10 batch workflow
    now honestly records such failures as `success: False`.
  - `SecureSessionManager.create_session` stores a wall-clock epoch
    timestamp (`time.time()`) in `created_at` instead of
    `os.times().elapsed` (process uptime) — the old value was unusable for
    `datetime.fromtimestamp()` or any comparison with real timestamps.
  - `SteganographyUnit.embed_data` fails closed on two silent-corruption
    paths: a payload containing the reserved end-of-payload delimiter
    (`b"#####END#####"` — extraction used to silently truncate at it,
    returning a prefix with no error), and a lossy output format
    (`.jpg`/`.jpeg` — JPEG compression destroys LSB bits, so embedding
    "succeeded" while extraction found nothing, with a misleading error).
    Both now raise a documented `ValueError` up front; the delimiter is
    exposed as `SteganographyUnit._END_DELIMITER` and the framing is
    unchanged (backward-compatible).
- **`SteganographyUnit.embed_data` output-format rule upgraded from a lossy
  blocklist to a proven-lossless whitelist** (quality round, 2026-12-31
  00:00). The `.jpg`/`.jpeg`-only blocklist still let silently-corrupting
  encoders through, both reproduced at runtime: `.webp` (Pillow's default
  save uses a lossy quality setting — embed reported success, extraction
  lost the payload) and `.gif` (palette quantization destroys LSB bits once
  the embedded image holds more than 256 distinct colors — embed reported
  success, extraction raised). Any suffix outside the new whitelist
  (`.png`, `.bmp`, `.tiff`/`.tif`, `.tga`, `.ppm`) is now rejected up front
  with a documented `ValueError` that names the accepted suffixes;
  unknown suffixes (`.dat`, no extension) get the same documented error
  instead of Pillow's raw "unknown file extension" exception.

### Changed
- `EnvelopeEncryptionManager.import_wrapped_key`: removed the per-member
  `security_level` scan after proving it unreachable — a string matching a
  member's value exactly is always accepted by the enum constructor, so the
  scan's match branch could never execute. Behavior is unchanged and now
  pinned: unknown `security_level` strings degrade to `KeyStorageLevel.STANDARD`,
  non-strings pass through untouched (quality round, 2026-12-31 00:00).

### Documentation
- **Release-round accuracy sweep (2026-12-31 02:00).** docs/10's stego
  whitelist note now lists `.tif` alongside `.tiff` (the code accepts both;
  the note omitted one of them), and the "إخفاء بيانات مشفرة" walkthrough
  block gained its missing `import os` and `SteganographyUnit` import —
  executed as written it raised `NameError` before the fix. Found and
  fixed by the round's 32-check verification sweep, which executes every
  documented claim: the carried-over 28-check 2.14.2 matrix plus 4 new
  checks for this release's surface (the SteganographyUnit whitelist
  behavior, the docs/07 + docs/10 stego claims and walkthroughs, and the
  DataProtectionManager fail-closed contracts as documented in docs/07).
- **docs/07 session-API drift repaired + two missing API entries added.**
  The SecureSessionManager section documented a fictional surface
  (`create_session(user_data, expiry_minutes=60)`, `get_session`,
  `delete_session` — none exist; every docs-driven user got
  `TypeError`/`AttributeError`). Rewritten to the real API
  (`create_session() -> str`, `get_session_data`, `set_session_data`,
  `destroy_session`, `KeyError` contracts) with a runnable example. Added
  the two `specialized_security` classes the "comprehensive" reference had
  never covered: `SteganographyUnit` (both new fail-closed guards
  documented, example executed) and `SecureDeletionUnit` (new `OSError`
  contract documented). The `prepare_data_for_encryption` /
  `restore_data_after_decryption` entries now state the empty-key and
  wrong-key `ValueError` contracts. docs/10's stego walkthrough note
  updated to reflect that the library now enforces the lossless-output
  rule the walkthrough only warned about.

### Tests
- 19 new tests in `tests/test_dev_round_2026_12_30.py`, every fix covered on
  both paths: empty-key rejection (prepare + restore), `None`-key semantics
  preserved, obfuscated roundtrip, wrong-key/corrupt-data `ValueError`
  (wrapped `zlib.error`), zero-byte/two-byte/truncated-field containers all
  raising the documented `ValueError` (not `struct.error`), a full container
  roundtrip proving the framing guard is happy-path-safe, erase
  happy/failed-unlink (file honestly kept + `OSError`) /missing-file paths,
  wall-clock `created_at`, the real session lifecycle, both stego guards,
  a Pillow-guarded stego roundtrip, and a docs/07 ↔ code contract test
  (real session API documented, fictional API gone).
- One behavior-pinning test updated to the new fail-closed contract:
  `test_diagnostics_hygiene.py`'s secure-deletion failure test asserted the
  old log-and-swallow behavior; its actual mission (diagnostics hygiene —
  failures never reach stdout/stderr) is preserved in
  `test_failed_remove_propagates_without_printing` with the exception route.
- Suite: **1355 passed + 7 skipped** (was 1336 + 7); minimal-install gate
  (package + pytest): **1087 passed + 95 skipped** (18 of the 19 new tests
  run there; the Pillow-guarded roundtrip skips without the `stego` extra);
  ruff (package gate), black (3 gated files) and mypy (59 modules) clean.
- Quality round (2026-12-31 00:00): 24 new tests in
  `tests/test_quality_round_2026_12_31.py` — the lossless-whitelist
  contract (contents pin, per-suffix rejection of `.webp`/`.gif`/`.jpg`/
  `.JPEG`/`.dat`/empty, rejection message naming the accepted suffixes,
  and embed/extract roundtrips through every whitelist entry), the five
  module-level import-guard flags exercised on their failure paths
  (quantcrypt/pqcrypto missing, the pre-1.0 pqcrypto spelling fallback,
  boto3 missing, zxcvbn missing — each run in a fresh module namespace so
  the real modules are never mutated), positive detection pinned wherever
  the dependency is installed, and the envelope `security_level`
  passthrough/fallback pins. One 2026-12-30 pin updated to the broadened
  stego contract (`test_embed_rejects_non_lossless_output_format`).
- Coverage reached **100% of the package (0 missed lines)**, up from 99.8%:
  the import-guard except branches are now executed by the fresh-namespace
  probes and the unreachable envelope branch is gone. Suite: **1379 passed
  + 7 skipped**; minimal-install gate: **1095 passed + 111 skipped**; ruff
  (package gate), black (3 gated files) and mypy (59 modules) clean.
- Real-user gate (quality round): built sdist+wheel, installed the wheel in
  a clean venv (core and core+`pqc`), verified `import zyracrypt`,
  `SimpleCrypt` text (Arabic payload) and file roundtrips, the CLI (`-m
  zyracrypt.cli --help` and `main()`), and all five `examples/*.py`
  scripts end-to-end (the hybrid-signing example exercises the real PQC
  path with the `pqc` extra and prints its documented install hint without
  it).

## [2.14.2] — 2026-12-30

### Fixed
- **`EnhancedAlgorithmManager`'s advanced-features integration works again —
  the third and last instance of the pre-2.1.0 migration-defect class**
  (development round, 2026-12-29 06:00). The module imported
  `advanced_features.ibe_cryptography` / `advanced_features.pqc_cryptography` /
  `key_management.enhanced_key_manager` through pre-2.1.0 top-level paths —
  the same defect class the 2.3.1 round fixed for GroupE2EEncryption and the
  2.14.1 release repaired for KeyManager's PQC unit — so
  `ADVANCED_FEATURES_AVAILABLE` was False in every environment (no
  top-level `advanced_features` package has existed since the 2.1.0
  migration) and the manager's PQC/IBE wiring was dead since 2.1.0: the
  quantum-resistant scheme planner crashed with
  `TypeError: 'NoneType' object is not callable` and the PQC trio stayed
  `None` for the wrong reason. The imports now resolve relatively to the
  real in-package units. Post-repair availability ladder: the recommendation
  engine and classical schemes always work; the quantum-resistant scheme
  plan (`create_hybrid_encryption_scheme(QUANTUM_RESISTANT)` —
  Kyber1024/Dilithium5) works without liboqs because
  `select_pqc_algorithm` is pure; the actual quantum-resistant encryption
  path and the PQC classes still require the liboqs backend
  (`pip install zyracrypt[pqc]`) and fail closed with the documented
  install-hint `ImportError` instead of a `NoneType` crash, with the
  `pqc_kem/pqc_sig/pqc_hybrid` trio degrading to `None` all-or-nothing so
  the classical paths stay universal. Also fixed a latent inconsistency on
  the QR encryption path: key generation and encapsulation now use the SAME
  recommended KEM (previously a Kyber1024 keypair was handed to the
  manager's default Kyber512 hybrid encryptor — unusable with a real
  backend).

### Tests
- Restored the release gate's minimal-install invariant (2026-12-28 06:00
  round, shipped in the 2.14.1 gate fix): the dev round's test file imported
  flask (the optional `[api]` extra) and built real PQC engines at module
  scope, which broke test collection under `publish.yml`'s "package + pytest
  only" test step (the v2.14.1 release run failed before its idempotent skip
  could fire). The three affected tests now carry function-level
  `pytest.importorskip` guards following the suite's established convention.
- **Package-wide AST regression guard**: no module inside `zyracrypt/` may
  import an in-package subpackage through a top-level absolute import —
  the audit test fails the suite the moment this defect class reappears
  (all three historical instances were silent feature-killers).
- 12 new tests in `tests/test_dev_round_2026_12_29.py`: import health from a
  neutral working directory (pip-user simulation), the alive QR scheme
  planning, the fail-closed liboqs degradation (all-or-nothing trio +
  install-hint `ImportError`), the same-algorithm KEM/hybrid wiring on the
  QR path (faked backend), the IBE dispatch branch with and without an IBE
  manager, and `select_pqc_algorithm`'s level mapping. The
  `test_coverage_round2` reload test now injects at the in-package import
  targets and restores the module's `__dict__` wholesale — fixing a latent
  cross-file pollution: `importlib.reload()` re-executes the module in the
  same dict, so the old reload-back left freshly re-created Enum identities
  visible to previously-bound methods (it only went unnoticed because
  alphabetical file order ran `test_core_coverage` before the reload).
- Suite: **1336 passed + 7 skipped** (was 1324 + 7); minimal-install gate
  (package + pytest, publish.yml's release step): 1069 passed + 94 skipped;
  ruff (package gate), black (3 gated files) and mypy (59 modules) clean.

### Documentation
- **`EnhancedAlgorithmManager` documented at 100% for the first time**
  (docs & release round, 2026-12-30 02:00). The repaired manager had no API
  reference entry and no guide section — docs/07-api-reference.md now carries
  a full `### EnhancedAlgorithmManager` section (availability ladder,
  `SecurityLevel`/`CryptographicPurpose`/`AlgorithmRecommendation`, the
  constructor, all five public methods, a runnable no-backend example, and
  the exact no-backend `ImportError` message) and docs/04-advanced-features.md
  gained a guide subsection under the Algorithm Agility chapter with the
  availability ladder and a four-step worked example. Every documented
  claim is executed against the shipped code (28-check verification sweep),
  and the whole 2.14.1 verification matrix was re-run at 2.14.2.

## [2.14.1] — 2026-12-29

### Fixed
- **`KeyManager`'s post-quantum methods work again — the PQC unit import
  was dead since the 2.1.0 package migration** (development round,
  2026-12-28 06:00). `key_manager.py` imported
  `PostQuantumCryptographyUnit` from the pre-2.1.0 absolute path
  (`post_quantum_cryptography.post_quantum_cryptography_unit` as a
  top-level package), so the `try` always failed, `PQC_AVAILABLE` was
  permanently False, and the documented `generate_pqc_key_pair()` /
  `simulate_qkd()` raised `NotImplementedError` in EVERY environment —
  the same migration-defect class the 2.3.1 round fixed for
  GroupE2EEncryption. The import now resolves relatively to the real
  in-package unit (mirroring `encryption_framework.py`), so both methods
  run through the documented placeholder unit. The unit's placeholder
  nature is now stated where it matters: the `KeyManager` class docstring,
  both method docstrings and the docs/07 KeyManager section say the
  material is dummy (interface compatibility and testing only, never real
  post-quantum protection — wire a real liboqs-python backend for
  production). Both happy paths and the no-unit `NotImplementedError`
  paths are pinned by tests.

### Tests
- **Coverage 99% -> 99.8% (misses 58 -> 13)** via 41 new tests in
  `tests/test_dev_round_2026_12_28.py` closing the reachable gaps found by
  the `--cov` sweep: both hybrid-bundle loader guards (malformed-payload
  `CorruptedDataError` via a decryptable-but-wrong-JSON bundle, and the
  `ml_dsa_87`/`dilithium5` pqcrypto alias branches via `sys.modules`
  stubs), PSI element serialization for int/bytes/other types in both
  `hash_set` and `map_intersection_to_original`, the PSI
  intersection-mismatch guard, the MPC coordinator's share-less
  threshold-signature run failing closed, Merkle-proof left-position and
  invalid-position handling, peppered password hashing, the PAKE failure
  channel, the Argon2id -> Argon2i outage fallback (and its fail-closed
  verification semantics), overlong/shrunken recorded-salt normalization,
  revoked-key filtering and rotation-with-expiry in the enhanced key
  manager, the no-boto envelope path plus KMS wrap/unwrap/master-key
  branches against stub clients (including the `KMS decryption failed`
  raise), the wrapped-key import level fallback, multisig guard branches
  (negative modular inverse, nonce-less partials, bad commitment types,
  sanity-check failure, unknown-key buckets/schemes/status), the
  group-E2E API `run()` contract, XML element type detection, and the
  DoD 5220.22-M missing-file error. `ThresholdSigner`'s four abstract
  methods now `raise NotImplementedError` instead of `pass` (clearer
  failure for half-implemented subclasses; already excluded from
  coverage), and the two environment-dependent optional-import guards
  (`key_manager`'s now-unreachable except branch, `pqc_cryptography`'s
  liboqs probe) carry `pragma: no cover` with the same justification the
  codebase already uses. Remaining 13 misses are environment-dependent
  import guards (quantcrypt/pqcrypto/zxcvbn/boto presence) and one
  unreachable defensive branch in the wrapped-key import.
- Suite: **1324 passed + 7 skipped** (was 1284 + 7); ruff (package gate),
  black (3 gated files) and mypy (59 modules) all clean.

## [2.14.0] — 2026-12-28

### Added
- **Machine-readable JSON output for the hybrid signing commands**
  (development round, 2026-12-27): `zyracrypt hybrid-keygen`, `sign` and
  `verify` now accept `--json`, following the established `doctor --json` /
  `benchmark --json` pattern. `hybrid-keygen --json` prints one summary
  object (bundle, public document, level, classical/pq algorithms, backend)
  instead of the three human lines; `sign --json` prints the signed path,
  signature-document path, size and SHA-256; `verify --json` prints a
  single verdict object for EVERY outcome — `{"valid": true, file, size,
  sha256, algorithm, sig_document}` with exit 0, `{"valid": false, ...}`
  with a `reason` (digest mismatch carries `recorded_sha256`; signature
  failures carry `reason` only) or `error` (unreadable input, malformed
  JSON, missing documents) with exit 1 — while the documented exit codes
  stay exactly 0/1/2, so scripts parse one channel and still key on the
  exit code. Human-readable output is unchanged without the flag. Errors
  in `--json` mode emit `{"error": "..."}` on stderr. 18 new tests in
  `tests/test_cli_json_output_2026_12_27.py` (happy + every failure path +
  text-mode-unchanged regression + a JSON-driven end-to-end pipeline),
  backend-guarded like the sibling signing tests. docs/16 (EN + AR) gained
  the `--json` rows, JSON samples and a `verify --json` verdict section
  with a jq recipe; docs/07, both READMEs' CLI rows and
  examples/cli_demo.sh (two new scripted verdict checks) updated. Suite
  1232 passed + 7 skipped (was 1214 + 7).

### Fixed
- **Hybrid CLI commands no longer crash with a raw traceback when no
  post-quantum backend is installed** (testing & quality round, 2026-12-28,
  found by a clean-venv real-user test of the built wheel: `pip install
  zyracrypt` + `zyracrypt hybrid-keygen` raised a bare
  `RuntimeError: No post-quantum cryptography library available`). All three
  hybrid subcommands (`hybrid-keygen`, `sign`, `verify`) now funnel engine
  construction through `cli._build_hybrid_engine` and exit 1 with ONE
  actionable line — `Error: no post-quantum backend available ... pip
  install "zyracrypt[pqc]" ... pip install quantcrypt` — respecting each
  command's output contract: keygen and sign emit the text line or a
  `{"error": ...}` JSON object on stderr in `--json` mode, verify emits its
  fail-closed `{"valid": false, "error": ...}` verdict on stdout in
  `--json` mode. The engine's own fail-closed `RuntimeError` is unchanged.
  10 new backend-guarded tests in `tests/test_pq_backend_ux_2026_12_28.py`
  simulate backend absence by monkeypatching the availability flags and
  pin every channel (text/JSON x keygen/sign/verify) plus the
  backend-present transparency of the helper.
- **The documented `pip install "zyracrypt[pqc]"` path now actually
  delivers a working backend on Linux**: the `pqc` extra previously
  shipped only `liboqs-python`, which the hybrid engine never probes (it
  probes quantcrypt and pqcrypto), so a user following the README to the
  letter still could not run hybrid signing. The extra now also installs
  `quantcrypt>=1.0.0` on Linux (`sys_platform == 'linux'`, same guard as
  the dev extra) — quantcrypt's wheels bundle the PQ primitives and need
  no native liboqs. Verified end to end in a clean venv: wheel + `[pqc]`
  extra -> `hybrid-keygen` / `sign` / `verify` all succeed
  (`backend: quantcrypt`); a bare wheel-only install fails cleanly with
  the new error (13/13 real-user checks) and the `[pqc]` install passes
  16/16.
- **Corrected the docs' "degraded backend: fallback" claim**: docs/16
  (EN + AR) said hybrid signing worked with NO PQC backend via a
  placeholder and `examples/hybrid_signing_persistence.py` crashed raw in
  that scenario. In reality `HybridPQCEngine.__init__` has raised
  `RuntimeError` before reaching the (unreachable) fallback code inside
  `_init_pq_algorithms` since v2.1.0 — and a silent placeholder PQ side in
  a "hybrid" signature would mask a classical-only security level, so
  fail-closed is the correct posture and the claim was wrong, not the
  code. The guide paragraphs (EN + AR) now state the requirement, the
  fail-closed rationale and the install path, the sample outputs show the
  real `backend: quantcrypt`, the verify sections document the new
  no-backend error behavior, both READMEs' install row and liboqs FAQ were
  updated, and the example now exits with a clean SKIP + install hint
  instead of a traceback. pip-audit on the real dependency tree (clean
  venv) found only the known watch item (pillow CVE-2026-137940, no fixed
  release upstream — stego floor documented in earlier rounds).
- **Coverage 98% -> 99%** (6763 statements, misses 106 -> 59): 42 new
  tests in `tests/test_coverage_round_2026_12_28.py` close the reachable
  gaps found by the `--cov` sweep — every group-E2E membership/guard
  ValueError, secure-key-store missing-key and atomic-save cleanup,
  KMS-pepper derivation paths, KDF parameter fast-fails, PAKE failure,
  Argon2 salt normalisation branches (derive + verify), Paillier prime
  edges / L-function / p==q regeneration / encrypted subtraction, ECDSA
  threshold aggregation happy+invalid, negative-Shamir mod-inverse,
  multisig unknown-scheme/unsigned-message, IBE uninitialized-system and
  missing-private-key errors, the steganography delimiter-not-found error,
  and the CLI's `--json` bundle-read error object. `if TYPE_CHECKING:`
  joined the coverage exclude_lines. Suite now 1284 passed + 7 skipped
  (was 1232 + 7); ruff (`ruff check zyracrypt`), black (3 gated files) and
  mypy (59 modules) all clean.

### Docs
- Docs & release round, 2026-12-27 (v2.13.0 published to PyPI in the same
  session). Every README/docs example re-executed against the released
  package: 13/13 PASS — the nine 2.12.0 checks (SimpleCrypt text/bytes/
  file, EncryptionFramework, wrapped-DEK envelope, docs/05 cross-level
  verification, the 0600-on-overwrite claim, error semantics, docs/07
  persistence, algorithm_info fields, the examples/ scripts) plus the
  2.13.0 additions: all five examples/*.py and examples/cli_demo.sh end to
  end, and a CLI signing walkthrough keyed to docs/16's claims — keygen
  (0600 verified), sign, verify, the randomized double-sign claim (two
  different, both-valid documents), the rename-is-harmless claim, tamper
  -> INVALID exit 1, foreign public key -> exit 1, missing --public ->
  usage exit 2, and the signature-document JSON anatomy matched field by
  field against real output. docs/16 (EN + AR) gained "The signature
  document" / "تشريح مستند التوقيع": the verified field map (format,
  version, basename-only file, size, sha256, classical/pq signatures,
  algorithm_info), the public-material-only property (algorithm_info never
  steers verification), and measured sizes (~6.5 KB signature document,
  ~3.7 KB public-keys document at level 128).

### Docs
- Docs & release round, 2026-12-28 (v2.14.0 published to PyPI in the same
  session: build -> twine -> verified 2 files on
  `pypi.org/pypi/zyracrypt/json`; tag `v2.14.0` + GitHub Release; publish.yml
  ran on the release event and skipped the upload idempotently; CI and the
  Security workflow green on the release commit). Every README/docs example
  re-executed against the released package: **23/23 PASS** — the 2.13.0
  checks (SimpleCrypt text/bytes/file including the default `<path>.zc`
  output, the documented EncryptionFramework AES-GCM pattern, wrapped-DEK
  envelope roundtrip, cross-level 192 sign/verify, 0600 on create+overwrite,
  algorithm_info fields, all six examples/*.py plus cli_demo.sh end to end,
  the CLI signing walkthrough with randomized double-sign, rename-is-harmless
  and the tamper/foreign-key/missing-`--public` exits 1/1/2, and the
  signature-document anatomy) plus the 2.14.0 additions: the `--json` output
  anatomy of all three hybrid commands matched field-by-field against real
  output (including the rule that `recorded_sha256` appears only on the
  digest-mismatch verdict), the fail-closed no-backend contracts for
  `hybrid-keygen`/`sign`/`verify` in both text and JSON channels (verified by
  monkeypatching the backend flags off around real CLI invocations), and the
  `pqc` extra verified in the built wheel's METADATA (`quantcrypt>=1.0.0` with
  `sys_platform == "linux"`).
- **Stale "degraded mode" claims removed from docs/05 and docs/07** — the
  same correction the previous round applied to docs/16 and both READMEs,
  now extended to the API reference and the post-quantum guide, which had
  kept older wording. docs/05's section (previously titled "وضع التدهور
  (عندما لا توجد مكتبة PQC)") claimed a simulation mode triggered "when no
  library works"; in reality the fail-closed constructor raises before any
  engine exists in that scenario, so the section is now "سلم التوافر ووضع
  المحاكاة" and the table's fallback row names the actual trigger (a
  library IS importable but its KEM/signature classes fail to match — the
  quantcrypt class-name drift scenario), with the "Failed to initialize"
  row labeled as a defensive guard that real environments never hit. docs/07's
  CLI paragraph no longer claims `verify` "works without a PQC backend via
  the degraded mode" (false since the fail-closed constructor — the 2.14.0
  actionable-error behavior is stated instead), and the HybridPQCEngine
  requirement note plus the `hybrid_sign` return description now describe
  the real partial-degradation path: with a backend available but no
  ML-DSA signature handle, only the PQ side degrades to the documented hash
  derivative while the classical ECDSA side stays real. A static
  consistency check in the verification script asserts the old claims stay
  gone (23/23).

## [2.13.0] — 2026-12-27

### Added
- **Hybrid signing from the terminal** (development round, 2026-12-26):
  three new CLI subcommands complete the signing story that 2.12.0's
  keypair-persistence API started. `zyracrypt hybrid-keygen --level
  {128,192,256} --bundle signer.zck [--public-out PATH]` generates a hybrid
  signing keypair, stores the private half in a passphrase-encrypted bundle
  (mode 0600 — also enforced on overwrite) and writes the public half to a
  shareable JSON document that names the classical curve, the PQ scheme and
  the backend. `zyracrypt sign FILE --bundle signer.zck` loads the bundle
  and signs the file's ACTUAL bytes into a self-describing signature
  document (`<file>.sig.json`) that embeds the file name, size and SHA-256
  digest; ECDSA randomization means signing the same file twice yields two
  different, both-valid documents. `zyracrypt verify FILE --public
  signer.zck.pub.json [--sig PATH]` runs the engine's fail-closed
  `hybrid_verify` over the real file bytes and exits 0 with VALID only for
  unmodified data — modified files, tampered/malformed signature documents,
  foreign public keys and missing files all exit 1 with INVALID/Error,
  usage errors exit 2; verification is level-agnostic (2.12.0) and works
  without any PQC backend via the documented degraded-mode placeholder
  (`backend: fallback`). Passphrases follow the existing `-p` /
  `--password-stdin` / hidden-prompt contract. The cli.py module docstring
  gained a subprocess doctest of the full keygen -> sign -> verify -> tamper
  flow; 21 new tests in `tests/test_cli_hybrid_signing_2026_12_26.py` cover
  every happy and failure path; docs/16 (EN + AR) gained the Hybrid signing
  section (and its TOC the entry), docs/07 names the new commands, both
  READMEs' CLI rows mention hybrid sign & verify, and examples/cli_demo.sh
  walks through keygen/sign/verify/tamper-rejection. Suite now 1170 passed
  + 7 skipped.

### Fixed
- Two further publish-gate contract violations, caught preventively by the
  2026-12-27 testing & quality round BEFORE the next release could trip
  them (the v2.12.0 release pushed the unguarded tests after publish.yml
  had already run): the 21 tests in `tests/test_cli_hybrid_signing_2026_12_26.py`
  build real hybrid signing keypairs through `HybridPQCEngine`, which
  raises `RuntimeError` in the publish gate's bare install (no
  liboqs/pqcrypto/quantcrypt) — the four test classes are now skipped
  there with the same `_hybrid_backend_available` guard the PQC suite
  uses; and the cli.py module docstring's keygen -> sign -> verify
  subprocess doctest fails for the same reason — the `[cli]` case of
  `tests/test_docstring_doctests.py` now carries the backend flag too
  (the full-extras CI job still validates it). Verified in a fresh bare
  venv (`pip install -e . + pytest`): exit 0, 30 targeted skips, zero
  failures. Dev-env suite: 1214 passed + 7 skipped (44 new tests).
- Two test-suite contract violations that broke the publish workflow's
  minimal-env gate (found by the 2026-12-26 docs & release round while
  publish.yml ran on the v2.12.0 release): `TestMypyGateRejectsBadCode`
  skipped on `shutil.which("mypy")` but invoked `python -m mypy`, so a
  machine with the mypy CLI on PATH but no mypy module in the running
  interpreter (fresh GitHub runner images, bare `pip install -e .`
  environments) ran the tests and failed them — the guard now checks
  `importlib.util.find_spec("mypy")`, matching the actual invocation;
  and the bundle-overwrite tests built real `HybridPQCEngine` instances
  without a backend guard, raising `RuntimeError` in environments with
  no liboqs/pqcrypto/quantcrypt — now skipped there like the sibling
  PQC tests. Bare-env suite: 947 passed + 29 skipped (was 7 FAILED);
  dev-env suite unchanged at 1149 passed + 7 skipped.
### Docs
- Docs & release round, 2026-12-26 (v2.12.0 published to PyPI in the
  same session). Every README and docs example re-executed against the
  installed package: 9/9 PASS (SimpleCrypt text/bytes/file, the
  EncryptionFramework and wrapped-DEK quickstarts, docs/05 cross-level
  verification, the persistence example incl. the 0600-on-overwrite
  claim, its error semantics, and all four examples/ scripts). New
  runnable example `examples/hybrid_signing_persistence.py` (save,
  reload, re-sign, level-agnostic verify, wrong-passphrase rejection,
  overwrite-permission tightening) with rows in the README/README_AR
  feature matrix and examples lists; docs/07's persistence entry now
  states the 0600 guarantee holds on overwrite and links the example;
  docs/05 links it too.

### Tests
- Coverage round (2026-12-27): 44 new tests in
  `tests/test_quality_round_2026_12_27.py` close the gaps the full-suite
  coverage report surfaced, focusing on the newest code and every
  remaining sub-95% module. `zyracrypt/cli.py` 96% -> 100% (the hybrid
  JSON document loaders' validation raises, the three OSError
  write-failure paths of hybrid-keygen/sign, the benchmark's
  wrong-plaintext self-check); `zyracrypt/doctor.py` 94% -> 100%
  (unimportable-OpenSSL and version-probe failure branches, ChaCha20 and
  ECDSA self-test failure reporting, the cryptography-unavailable problem
  branch, missing-dependency warnings, both PQC branches of
  format_diagnostics); `secure_enclave_mpc.py` 94% -> 100% (abstract
  provider contract via a super-delegating stub, EnclaveCapabilities
  defaults, AttestationReport.to_dict, share reception, Shamir
  reconstruction failure); `white_box_cryptography.py` 94% -> 100%
  (S-box transform callback, key-length validation, unknown-key and
  unknown-content raises, key-storage obfuscation round trip, on-disk
  table reload after cache loss); `group_e2e_api.py` 92% -> 99%
  (every route's 500 error handler plus the binary-field decode helper;
  the only uncovered line left is `app.run()`, which cannot execute in a
  test). Suite: 1214 passed + 7 skipped (was 1170 + 7); total uncovered
  lines 167 -> 104.

### Security
- Quality round (2026-12-27): adversarial review of the 2026-12-26 CLI
  hybrid-signing commit — clean. Passwords flow through the existing
  `-p`/`--password-stdin`/prompt contract; the private bundle stays
  passphrase-encrypted at mode 0600 (overwrite included); signature and
  public documents carry only public material (basename, size, digest —
  never full paths); base64 decoding is strict (`validate=True`); verify
  is fail-closed over the actual file bytes with every malformed-input
  branch exiting 1 via the `main()` handler net; `algorithm_info` is
  never trusted by verification. pip-audit over the dependency tree:
  certifi PYSEC-2026-4320 resolved by upgrading to >= 2026.10.18;
  pillow CVE-2026-137940 remains open upstream (no fixed release yet;
  stego floor documented — unchanged watch item). Real-user acceptance:
  sdist+wheel built, wheel installed into a clean venv — import, 9/9
  acceptance checks pass (SimpleCrypt text/bytes/file roundtrips incl.
  Arabic payload + wrong-password rejection, CLI encrypt/decrypt, CLI
  hybrid-keygen 0600 + sign + verify + tamper rejection, all six
  examples/ scripts).


## [2.12.0] — 2026-12-26

### Added
- **Hybrid signature keypair persistence**
  (`zyracrypt.advanced_features.hybrid_pqc_enhanced`):
  `save_hybrid_signature_keypair(path, public_keys, private_keys, passphrase)`
  writes BOTH halves of a signing keypair to a single passphrase-encrypted
  bundle so signing can resume in another process (`hybrid_sign` needs the
  live classical EC object, which previously existed only in the generating
  process — cross-process hybrid signing was impossible).
  `load_hybrid_signature_keypair(path, passphrase)` rebuilds the exact
  `(public_keys, private_keys)` pair, including the live `classical_obj`.
  The bundle is ALWAYS encrypted (scrypt n=2**14/r=8/p=1 → AES-256-GCM with
  a fresh 16-byte salt and 12-byte nonce per save), created with owner-only
  mode 0600, and stores both halves so sign/verify stay mutually consistent
  (the degraded-mode placeholder pq key's random public tail is preserved
  verbatim). Error semantics match the package contract: wrong passphrase or
  modified bundle → `WrongPasswordError`, structural damage or unknown
  bundle version → `CorruptedDataError`, empty passphrase / missing keypair
  fields / unsupported curve → `ValueError` (only P-256/P-384/P-521). Docs:
  new persistence + cross-level verification sections in docs/05 (blocks
  executed against the installed package), entries in docs/07. 23 new tests
  in `tests/test_hybrid_signature_persistence_2026_12_25.py`.

### Fixed
- **Hybrid signature verification is now level-agnostic.**
  `hybrid_verify` deserialised the classical public key against the
  VERIFIER's configured curve, so a signature generated at one security
  level could never verify under an engine configured at any other level
  (a 128-level signature was unverifiable with a 192/256-level engine). It
  now reads the curve the signature DECLARES
  (`algorithm_info['classical']`: `ECDSA-P256`/`P384`/`P521` — the names
  introduced in 2.11.1), keeping the engine's curve as fallback for
  keypairs without `algorithm_info` and for unknown names. Failure paths
  stay fail-closed (`False`, never an exception), including a lying curve
  declaration whose blob size mismatches. `hybrid_verify`'s `public_keys`
  annotation is corrected to `dict[str, Any]` (its `algorithm_info` entry
  is a dict, not bytes). 19 tests pin the 9 level combinations, cross-level
  tamper rejection and the fallback semantics.
- **The quantcrypt backend actually engages now.** The engine probed
  `MlKem768`/`Kyber1024` class names, but current quantcrypt releases ship
  the NIST names (`MLKEM_512/768/1024`), so the branch never ran and
  engines silently degraded to the no-library simulation even with
  quantcrypt installed; the assumed KEM call surface
  (`generate_keypair`/`encapsulate` returning `(shared_secret,
  ciphertext)`) also mismatches the real 1.0+ API (`keygen`/`encaps`
  returning `(ciphertext, shared_secret)`) and no DSS handle was ever
  wired, so signatures degraded to placeholders. quantcrypt handles are now
  wrapped in `_QuantcryptKemAdapter`/`_QuantcryptDssAdapter` (both release
  families normalize onto the same uniform surface as the pqcrypto
  adapters — including the legacy `(shared_secret, ciphertext)` order and
  bool-returning `verify`), the engine's per-library branches collapse into
  the uniform calls, and real ML-DSA-87 signs when quantcrypt is the
  backend. `quantcrypt>=1.0.0` (linux) joins the dev extra so CI exercises
  the real backend; 9 new tests in
  `tests/test_quantcrypt_backend_2026_12_25.py` (real ML-KEM/ML-DSA
  end-to-end + legacy/modern stub spellings). Watch item: quantcrypt pulls
  `orjson` transitively (dev-only, unused by ZyraCrypt) whose latest
  release 3.13.0 carries 8 unfixed advisories (PYSEC-2026-4403/4404/4405/
  4406) — no version pin dodges them, so the Security workflow ignores
  exactly those four IDs with justification until upstream ships a fix.
- Dead-path cleanup in the hybrid engine (queued by the 2026-12-25 quality
  round): the `keygen()` fallback branch behind an always-true `hasattr` on
  the DSS adapter is removed, as are the redundant `hasattr` probes on
  `pq_dss` in `hybrid_sign`/`hybrid_verify` — spelling differences resolve
  inside the adapters, and spy tests pin that the engine drives the uniform
  `generate_keypair`/`sign`/`verify` surface only.
- **Saved hybrid key bundles are now forced to 0600 on overwrite too**
  (testing & quality round, 2026-12-26). `save_hybrid_signature_keypair`
  relied on `os.open`'s mode argument, which only applies when the file is
  CREATED — re-saving over an existing bundle created by an older tool or
  with wider permissions left those wider permissions in place, silently
  contradicting the "mode 0600" guarantee while the file holds private key
  material. The save path now calls `os.fchmod(fd, 0o600)` before writing
  (the same tightening the integrity-protected audit log already applied),
  with correct fd ownership handling so a failed `fdopen`/`write` never
  closes an fd twice or masks the original error. Found by the new
  coverage round: 32 tests in `tests/test_quality_round_2026_12_26.py`
  cover the overwrite tightening (fresh-create and over-a-0644-file),
  fd-cleanup failure paths, and lift `pqc_cryptography` 38%→99%
  (fake-backend wrapper glue + real-AES-GCM hybrid encrypt/decrypt paths:
  full-length and <32-byte shared-secret key derivation, IV/tag/slicing,
  custom symmetric ciphers, tamper rejection), `security_hardening`
  90%→100% (lockout expiry, anomaly detection, audit-log verification
  edge cases, handler-exception swallowing, critical-IP blocking,
  validate_input error path) and the `post_quantum_cryptography` package
  56–89%→100% (ImportError branch of the package init, `is_pqc_available`
  in both states, `simulate_qkd`, placeholder KEM surface). Real-liboqs
  hybrid roundtrip auto-skips without the backend. Suite now 1149 passed +
  7 skipped; TOTAL coverage 96%→98%.

### Security
- Re-audited the last five commits' changes (hybrid signing-key
  persistence, quantcrypt adapters, security-workflow exemptions) with an
  adversarial eye on input lengths, key management and sensitive-data
  flow: bundle parsing validates magic/version/minimum length before
  slicing, AES-GCM authentication failure maps to `WrongPasswordError`
  (fail-closed), EC key reconstruction keeps `cryptography`'s point
  validation on the hostile path, and sign/verify stay fail-closed booleans
  (quality round, 2026-12-26). The one concrete gap found — overwrite
  permissions on saved key bundles — is fixed above. `pip-audit` on a
  clean install of the zyracrypt wheel reports **zero advisories** on the
  runtime dependency face (cryptography 51.0.1, PyNaCl 1.6.2,
  argon2-cffi 25.1.0, defusedxml 0.7.1). Watch items unchanged:
  pillow 13.0.0 remains the latest release (CVE-2026-137940 still without
  an upstream fix; ZyraCrypt does not exercise ImageMath) and orjson
  3.13.0 remains unfixed (PYSEC-2026-4403/4404/4405/4406, dev-only via
  quantcrypt, justified ignores in the Security workflow stay).

## [2.11.1] — 2026-12-25

### Fixed
- **Hybrid signatures now verify at every security level** (docs & release
  round, 2026-12-25 — found by re-running the docs/05 signing example
  against the installed package). `generate_hybrid_signature_keypair`
  hardcoded a P-256 classical key (64-byte `x||y` blob) while
  `hybrid_verify` deserialises the classical public key against the
  ENGINE's configured curve — P-384 at level 192 (48-byte coords) and
  P-521 at level 256 (66-byte coords) — so **every signature generated
  at levels 192 and 256 failed its own verification** (level 128 was the
  only working level). The classical signature key is now generated on
  the level's curve and serialized with matching coordinate sizes, and
  `algorithm_info['classical']` names the real curve (`ECDSA-P256` /
  `ECDSA-P384` / `ECDSA-P521`). 10 new tests in
  `tests/test_hybrid_signature_levels_2026_12_25.py` (round trip +
  tamper rejection at 128/192/256, cross-instance verification at the
  same level, curve naming and blob lengths, unknown-curve default).
  Signatures made previously at 192/256 could never verify, so no valid
  artifacts are invalidated.
- **`HybridPQCEngine.security_config` is now isolated per instance**
  (same round). The constructor handed every engine a *reference* to the
  shared `SECURITY_LEVELS` entry, so tuning one engine's curve (or any
  `SecurityLevel` field) silently rewired every engine constructed from
  that level — a state leak the new signature tests caught when an
  unrelated test observed `classical_curve == "x25519"`. The constructor
  now hands each engine a `dataclasses.replace` copy.

### Docs
- **docs/05-post-quantum.md**: the security-level table now reports what
  the engine actually configures (ML-KEM-768 at 128 **and** 192,
  ML-KEM-1024 at 256 — the old table said Kyber512/Kyber768/Kyber1024,
  which never matched the code) with an ML-KEM-vs-Kyber naming note; a
  new "وضع التدهور" section documents the degraded ladder (the two
  constructor RuntimeErrors, the quantcrypt fallback, the `fallback`
  simulation — classical half real, PQ half random by design and hence
  not round-trippable, degraded-mode placeholder signatures consistent
  since 2.11.0).
- **docs/07-api-reference.md**: the `HybridPQCEngine` requirement note no
  longer claims liboqs (the engine uses `pqcrypto`/`quantcrypt`); the
  signature keypair section documents the level curve contract and the
  `hybrid_sign` return type is corrected to `dict[str, bytes]`; the
  per-instance `security_config` copy is documented.

## [2.11.0] — 2026-12-25

### Added
- **`--password-stdin` on the CLI password commands** (`encrypt`, `decrypt`,
  `encrypt-text`, `decrypt-text`) — the scripts-and-CI way to supply the
  password. Reading the first stdin line keeps the password out of shell
  history and the process list (`-p` leaks both), and works without a
  terminal where the hidden `getpass` prompt cannot. Only the first line is
  consumed (trailing `\n`/`\r\n` stripped, the rest ignored);
  `-p` + `--password-stdin` together and an empty/closed stdin are usage
  errors (exit 2), wrong passwords stay operational errors (exit 1).
  13 new tests in `tests/test_cli_password_stdin.py` (in-process with a
  stubbed stdin + real subprocess pipes) plus four new `cli.py` doctests;
  documented in docs/16 EN+AR (new "Password input modes" section), docs/07
  CLI section and both READMEs. (development round, 2026-12-24)

### Fixed
- **Hybrid PQC engine placeholder signatures now verify in degraded mode**
  (quality round, 2026-12-25). `generate_hybrid_signature_keypair`'s
  no-scheme fallback — used whenever no ML-DSA/Dilithium handle is
  available (pqcrypto without the sign schemes, quantcrypt-mode engines,
  or the no-library simulation) — generated two *independent* random
  blobs for the PQ public and private material, while the placeholder
  signer derives from `private[:32]` and the placeholder verifier from
  `public[:32]`. Every degraded-mode signature therefore failed its own
  verification, contradicting the documented "placeholder sign/verify
  stay mutually consistent" contract. The fallback public blob now
  starts with exactly the private one (`private[:32] + os.urandom(32)`),
  so degraded-mode sign/verify round trip and reject tampering as
  documented; the real ML-DSA signing paths are unchanged. Found by the
  new degraded-mode coverage round: 12 tests in
  `tests/test_hybrid_pqc_fallbacks_2026_12_25.py` (constructor
  RuntimeErrors, pre-1.0 adapter spellings, quantcrypt branch via stub
  handles, no-scheme placeholder signing, no-library simulation,
  unknown-curve defaults) take `hybrid_pqc_enhanced.py` from 79% to 97%
  covered.

### Security
- Assessed **pillow CVE-2026-137940 / GHSA-rr9w-vmjp-9cg9** (ImageMath
  integer division/modulo can trap on `INT32_MIN / -1` with a crafted
  mode-`I` TIFF; every Pillow release up to 13.0.0 is affected and no
  fixed release has been published yet). ZyraCrypt is **not exploitable**
  through its own API: `SteganographyUnit` (the only Pillow consumer)
  uses `Image.open/convert/load/save` exclusively and never `ImageMath`.
  The `stego` extra floor will be bumped as soon as Pillow ships the fix
  (tracked in docs/ROADMAP.md). An exact-surface `pip-audit` of a clean
  install of `zyracrypt[api,stego]` 2.10.2 reports no other advisories;
  the tornado/urllib3/vtk/weasyprint hits seen in the maintenance
  sandbox belong to the sandbox toolchain, not the published dependency
  surface. (quality round, 2026-12-25)

## [2.10.2] — 2026-12-24

### Fixed
- **`EnvelopeKeyManager` master-KEK reuse now extends across manager
  instances** (development round, 2026-12-23). The 2.10.1 fix made the
  master KEK stable *within* one instance, but a fresh
  `EnvelopeKeyManager` over the same provider/storage still minted
  another KEK — the historical `wrapped_keys` lookup (description
  `Master KEK`) can never match a generated key, so key sprawl resumed
  with every reconstruction. `_ensure_master_kek` now adds a
  provider-store reuse step after the legacy scan: when the provider
  keeps a queryable store (`keys`, e.g. `LocalDevKMSProvider`), it
  reuses a `role: master_kek` key — preferring the KEK that the stored
  DEKs actually reference, then the oldest by creation time — and only
  mints when none of cache / legacy wrapped entry / provider key
  exists (providers without a queryable store, such as remote KMS
  adapters, keep the previous mint-per-instance behaviour). New
  `tests/test_kek_reuse_round.py` (11 tests) covers both directions:
  cross-instance reuse (fresh instances share one KEK across distinct
  and reloaded provider stores), the DEK-referenced-KEK preference
  after a master-KEK rotation, legacy-entry precedence, the
  stale-cached-KEK fallback to the provider store, the storeless
  provider boundary (mints per instance, DEK round trip still works),
  and DEK wrap/unwrap under the shared KEK for AES-128 and ChaCha20.
  Suite: **1030 passed + 6 skipped** (1036 items); ruff, black and
  mypy (59 modules) clean.

## [2.10.1] — 2026-12-23

### Fixed
- **`SecureKeyGeneration.secure_signing` now produces commitment-verified
  threshold signatures for the full participant set** (development round,
  2026-12-22). Two defects in the post-2.10.0 flow are gone: (1) shares were
  transferred by index 1 only, so any multi-participant signing list left
  `_check_computation_ready` unsatisfied and returned `None` — signing
  effectively worked only for the first participant; (2) the signature was a
  plain hash of whatever shares got transferred, so an accidental partial
  set could yield an unverified digest. `distributed_key_generation` now
  records a SHA-256 **key commitment** in the coordinator's enclave (the raw
  key still lives solely in the XOR-split shares), `secure_signing`
  transfers each listed participant's actual share (any index), reconstructs
  the key via XOR and only signs when it matches the commitment. The XOR
  demo scheme is N-of-N, so signing succeeds for the full participant list
  and fails soft (`None`) for partial subsets, tampered shares or a missing
  commitment; direct (manual) `threshold_signature` computations without a
  source id keep the historical combine-and-hash behaviour. New
  `tests/test_secure_signing_round.py` (12 tests: happy, determinism,
  message binding, single-participant backward compatibility, partial
  subsets, tampering detection, fail-closed executor, commitment storage)
  and the multi-participant case in `tests/test_coverage_round_2026_12_22.py`
  updated to the new contract. Suite: **943 passed + 6 skipped** (949 items);
  ruff, black (CI scope + touched files) and mypy (59 modules) clean.

### Documentation
- **`EnvelopeKeyManager` guide + API reference, README quickstart accuracy**
  (3/3 release round 2026-12-23): the hierarchical KEK/DEK manager from
  `key_management/kms_provider.py` — the class whose master-KEK lookup was
  fixed in this release — had no user-facing documentation. docs/03 gained a
  "هرمية المفاتيح عبر EnvelopeKeyManager" guide section (full KEK→DEK
  walkthrough: generate/get/rotate/rewrap/delete with a self-contained
  example executed verbatim against the installed package, plus the 2.10.1
  master-KEK stability note and the dev-provider warning), and docs/07 gained
  a full reference section (`__init__`, `generate_dek`, `get_dek`,
  `rotate_dek`, `rewrap_keys`, `delete_key`, `list_keys`,
  `get_key_metadata` — every signature, return type and raised exception
  cross-checked against the source). README's SimpleCrypt quickstart file
  example is now self-contained (creates its demo `report.pdf` first) so the
  whole README block set runs end-to-end; a stateful sweep re-executed all
  five README examples against 2.10.1 — 5/5 green.
- **MPC reference completion + post-2.10.0 example-accuracy fixes** (3/3
  docs round 2026-12-22): docs/07 gained its first full reference sections
  for `MPCCoordinator` (register / bytes-aware `create_computation` /
  `submit_secret_share` / execute+result / status) and `SecureKeyGeneration`
  (`distributed_key_generation`, `get_key_info`, `secure_signing` with the
  documented index-1-share requirement and the soft `None` failure) — every
  new example executed against the installed package and its printed output
  matched to the comments; the stale `EnclaveType` constant list in docs/07
  was corrected to the real members (`SECURE_MEMORY` + `HSM_ENCLAVE`, not
  `HARDWARE_ENCLAVE`); docs/04 gained a "التوقيع الآمن الموزع (Secure
  Signing)" subsection with a verified threshold-signing example plus the
  2.10.0 regression note (the flow previously returned `None` always);
  docs/13 (FAQ) now states the `stego` extra requirement right next to its
  stego example (the only stego page the 2.10.0 docs sweep had not touched).
  The three existing MPC examples in docs/04 and the docs/18 MPC block were
  re-executed against the fixed package — all green. Sphinx site still
  builds warning-free under `sphinx -W`.

### Security
- **Dependency audit (2/3 quality round, 2026-12-23)** — `pip-audit` scoped
  to ZyraCrypt's actual runtime + extras tree (the full sandbox scan flags
  hundreds of unrelated packages, so the audit was pinned to the 24 packages
  ZyraCrypt really ships). Three findings, all assessed:
  (1) `dnspython` 2.8.0 (transitive via `email-validator`) carried
  CVE-2026-114605 / CVE-2026-128089 — ZyraCrypt never pins it, so every
  fresh install already resolves to the fixed 2.9.x line; the local dev
  environment was upgraded to 2.9.2. No manifest change required.
  (2) `pillow` 13.0.0 (`stego` extra) carries CVE-2026-137940
  (ImageMath `INT32_MIN / -1` divide trap, DoS only, **no fixed release
  upstream yet**). Verified not reachable through ZyraCrypt: the
  steganography unit performs LSB embedding/extraction only — no
  `ImageMath` usage anywhere under `zyracrypt/` (grep-verified) and no
  arithmetic on mode-`I` images. Documented for the next release round to
  bump the floor once upstream ships a fix.
  (3) An adversarial re-read of the last five commits (`git log -5`) with
  focus on the new commitment-verified `secure_signing` path confirmed the
  fail-closed design: missing commitment, missing shares or tampered shares
  all yield `None`, message bytes/str handling is explicit, and no key
  material is stored outside the enclave share set. No action items.

### Fixed
- **`EnvelopeKeyManager._ensure_master_kek` minted a new master KEK on
  every call** (found by the 2026-12-23 coverage tests): the lookup searched
  `wrapped_keys` for a `KEY_WRAPPING` entry described `"Master KEK"`, but
  generated KEKs are (a) registered in the provider's own key store — never
  in `wrapped_keys` — and (b) created with the description
  `"Master Key Encryption Key"`, so the lookup could never match and every
  constructor call plus every `generate_dek` produced a fresh KEK
  (key sprawl in the dev store). The chosen KEK id is now cached on the
  instance and re-validated against the provider's store when it keeps one,
  so one manager instance reuses a single master KEK; the historical
  wrapped_keys lookup is retained for stores that legitimately carry a
  `Master KEK` entry. mypy (59 modules) and ruff stay clean.

### Tests
- **Coverage round 2026-12-23** — 76 new tests in
  `tests/test_coverage_round_2026_12_23.py` targeting the four modules that
  sat below the 90% bar: `key_management/kms_provider.py` (82% → **95%**:
  serialization roundtrips, AEAD context binding with wrong-context
  `InvalidTag`, wrap/unwrap/rotate/delete flows, `get_key_metadata` proven
  to strip key material, corrupt-storage tolerance, abstract-body probes),
  `key_management/envelope_encryption_kms.py` (87% → **96%**: the AWS-KMS
  paths driven by an in-memory fake `kms_client` — master-key reuse,
  creation failure, KMS wrap/unwrap roundtrip and failure — plus local
  fallback errors, integrity-check tampering, unknown wrapping algorithms
  and export/import security-level fallbacks),
  `advanced_features/side_channel_protection.py` (82% → **100%**: blind/
  unblind RSA roundtrip against a real keypair, constant-time table lookup
  error paths, HMAC verification, guard context managers and the
  `timing_safe` / `cache_safe` / `power_analysis_safe` decorators, secure
  memory zeroization), and `advanced_features/homomorphic_encryption.py`
  (86% → **97%**: Paillier ciphertext arithmetic including mixed-key
  rejections, no-key and out-of-range encrypt/decrypt guard rails, the
  secure-voting tally and private-analytics weighted sum), plus the two
  fail-loud defensive branches of `core_cryptography` itself (the
  streaming instance without key or password, and an unhandled symmetric
  recommendation inside `encrypt_with_recommended_algorithm`) —
  `core_cryptography` now sits at a true 100% with every guard verified.
  Total coverage 94% → **95%**; suite **1019 passed + 6 skipped** (1025 items).
- **Real-user verification round** — the freshly built 2.10.0 wheel was
  installed into a clean venv and exercised end to end: `import zyracrypt`,
  SimpleCrypt text roundtrip (Arabic/unicode payload), file roundtrip via
  `encrypt_file` / `decrypt_file`, wrong-password rejection
  (`WrongPasswordError`), tampered-ciphertext rejection
  (`CorruptedDataError`), the full CLI surface (`--version`, `info`,
  `encrypt`/`decrypt` file roundtrip) and all five `examples/` scripts
  (`quickstart.py`, `file_encryption.py`, `key_management_demo.py`,
  `fernet_interop.py`, `cli_demo.sh`) — every one green.

## [2.10.0] — 2026-12-22

### Changed
- **`pillow` is now an optional dependency** (ROADMAP Week-4 item
  "Packaging extras review; trim heavy dependencies"): LSB steganography is
  the only feature that uses pillow, so it moved out of the core
  dependencies into a dedicated `stego` extra — `pip install zyracrypt[stego]`
  — and joined the `all` extra. Importing `zyracrypt` or
  `zyracrypt.specialized_security` (including instantiating
  `SteganographyUnit`) never requires pillow; only `embed_data()` /
  `extract_data()` do, and without it they raise a clear `ImportError`
  pointing at the install command instead of a bare `ModuleNotFoundError`.
  `requirements.txt` now mirrors the slimmer core exactly (and gained the
  previously missing `defusedxml>=0.7.1` floor). `zyracrypt doctor` moved
  pillow out of the hard-dependency table into the optional-extras row
  (`extras : api ? | database ? | email ? | stego yes/no`) — a missing
  `stego` extra is reported, never fatal, and no longer warns. CI installs
  the `stego` extra for the test job, and the clean-install smoke test now
  proves `zyracrypt.specialized_security` imports without pillow and that
  the lazy guard fires with the right hint. Docs refreshed everywhere the
  dependency story was told: both READMEs (extras block + requirements),
  docs/01 (dependency table rebuilt with real floors + a new extras table),
  docs/10 and docs/12 (stego sections), docs/14 (deployment requirements
  sample), docs/16 EN+AR (doctor prose + output sample regenerated from a
  real run) and docs/18. New `tests/test_stego_extra.py` (14 tests) covers
  both paths: embed / extract / lazy-loader `ImportError`s with the install
  hint, the chained `__cause__`, a fresh-interpreter PIL-blocked import of
  `zyracrypt.specialized_security`, and packaging wiring contracts
  (pyproject, requirements.txt, doctor, ci.yml). `tests/test_doctor.py` and
  `tests/test_security_hardening.py` updated to the new pillow-as-extra
  contract. Suite: **822 passed + 6 skipped**; ruff, black (CI scope) and
  mypy (59 modules) clean.

### Fixed
- **`MPCCoordinator.create_computation` no longer rejects binary function
  specs** (`advanced_features.secure_mpc_enclaves`). The computation id is
  derived from a `json.dumps` of the spec, and any spec carrying raw bytes —
  most notably the `message` of a `threshold_signature` created through
  `SecureKeyGeneration.secure_signing`, whose own docstring and type hints
  say `message: bytes` — exploded with
  `TypeError: Object of type bytes is not JSON serializable`. The id hash
  now serialises bytes-aware (hex for bytes/bytearray, `str` otherwise), so
  threshold-signature computations can actually be created. Found by the
  new `tests/test_coverage_round_2026_12_22.py` failure-path tests.
- **`SecureKeyGeneration.secure_signing` reads shares from the correct
  enclave** (`advanced_features.secure_mpc_enclaves`). Generated shares are
  stored by `submit_secret_share` inside the coordinator's enclave, but the
  signing helper looked them up in `SecureKeyGeneration`'s own separate
  `SecureEnclave`, which nothing ever writes to — so every
  `secure_signing` call silently found no shares and returned `None`.
  Found by the same round; the happy path now returns a real 32-byte
  signature.

### Testing
- Coverage round: new `tests/test_coverage_round_2026_12_22.py` (109 tests,
  happy + failure paths each) pushing `secure_mpc_enclaves` 65% → 99%,
  `secure_multi_party_computation` 75% → 98%, `threshold_multisig_enhanced`
  79% → 97%, `enhanced_kdf_password` 81% → 94% and `envelope_encryption_kms`
  79% → 87%; package total coverage **90% → 94%**. Full suite: **931 passed
  + 6 skipped**; ruff, black (CI scope) and mypy clean.

## [2.9.0] — 2026-12-20

### Added
- **`zyracrypt doctor` — environment diagnostics** (ROADMAP Week-4 item): a
  new CLI subcommand backed by the new `zyracrypt/doctor.py` module, with
  `collect_diagnostics()` and `format_diagnostics()` also re-exported from
  the top-level package. The report covers versions (Python including the
  supported-range verdict — below 3.10 is an error, above 3.13 a warning —
  `zyracrypt`, `cryptography`, the OpenSSL backend text, pynacl,
  argon2-cffi, pillow, defusedxml), the optional backends (liboqs probed via
  a direct `oqs` import so unrelated missing extras cannot distort the
  verdict — availability plus the enabled KEM/signature mechanisms — and the
  `api`/`database`/`email` extras) and four **real self-tests**: AES-256-GCM
  round trip, ChaCha20-Poly1305 round trip, ECDSA P-256 sign/verify and a
  full `SimpleCrypt` password round trip. Human-readable output by default;
  `--json` prints the exact `collect_diagnostics()` dict. Exit code `0` only
  when every core check passed (`Status: OK`), `1` on any core failure —
  missing optional components never fail the command, so the command doubles
  as an install/CI smoke test
  (`zyracrypt doctor --json | jq -e '.status == "ok"'`). 26 new tests in
  `tests/test_doctor.py` pin the happy path and every failure path (a lying
  cipher, a broken `SimpleCrypt` round trip, Python below the minimum /
  above the ceiling, a missing hard dependency vs a missing optional one, a
  failed OpenSSL probe, and healthy / half-broken / import-failed liboqs).
  The new module's docstring examples run in CI (the doctest step now covers
  simple + cli + doctor) with a minimum-example guard in
  `tests/test_docstring_doctests.py`. Suite: **690 passed + 4 skipped**.
- **Documentation for doctor**: new sections in `docs/16-cli-guide.md` and
  `docs/16-cli-guide-ar.md` (TOC entries, options, exit-code semantics and a
  CI health-gate recipe; also fixes a broken TOC anchor in both files), a
  `zyracrypt.doctor` API section in `docs/07-api-reference.md`, the module in
  the Sphinx `api.rst`, CLI rows/console blocks updated in both READMEs, and
  a doctor step in `examples/cli_demo.sh`.

### Security
- **Group-key export now really uses the member's public key**
  (`advanced_features/group_e2e_encryption.py`, found by the 2026-12-20
  security round). `export_group_key_for_member()` used to ignore the
  `member_public_key` argument and return a fresh AES wrap key *in plaintext*
  (`temp_key`) next to the AES-GCM-sealed group key, so anyone who could read
  the response could unwrap the group master key — while the docs promised
  public-key wrapping. The payload is now sealed with AES-256-GCM under a
  random wrap key that reaches the member exclusively through real
  public-key cryptography: EC public keys (any named curve) use ECIES
  (ephemeral ECDH + HKDF-SHA256 with a purpose-bound `info`, ephemeral public
  key published as `ephemeral_public_key`), RSA public keys use an
  RSA-OAEP (MGF1/SHA-256) envelope (`encrypted_wrap_key`). The result carries
  a `scheme` field (`ecies-p256` / `rsa-oaep-envelope`) and no plaintext
  secret; `temp_key` is gone. Public keys are accepted as PEM/DER bytes,
  PEM strings or loaded key objects and are strictly validated (garbage or
  non-EC/RSA keys raise `ValueError`). New module-level
  `decrypt_exported_group_key()` unwraps on the member side. The HTTP route
  `/api/groups/<id>/key-export/<member>` keeps returning base64-encoded
  fields (`_decode_binary_data` learned the new field names). Pinned by
  `tests/test_group_key_wrap_2026_12_20.py`: ECIES/RSA round trips (PEM, DER
  and loaded objects), a P-384 key, plaintext-secret absence, unknown
  scheme/key-type mismatch/unknown scheme failures, wrong-key `InvalidTag`,
  key-distribution guard rails and a full Flask-route export→unwrap
  round trip. **Behaviour change**: consumers of the old insecure
  `temp_key` field must migrate to the wrapped schemes.

### Fixed
- **`ShamirSecretSharing.reconstruct_secret()` now returns the exact
  original secret length** (`advanced_features/threshold_multisig_enhanced.py`,
  found by the 2026-12-20 docs-example sweep). Reconstruction always
  returned 32 bytes (the field width): a 16-byte key round-tripped to 32
  bytes with 16 leading NUL bytes, so every downstream decryption on the
  reconstructed key broke. `split_secret` now records the original length
  in each share's metadata and `reconstruct_secret` restores it exactly
  (round trip is identity for any length 1–32 bytes, any threshold-sized
  share subset; secrets starting with NUL bytes included). Shares without
  the metadata (produced by older versions) keep the legacy fixed 32-byte
  output for backward compatibility. Pinned by four new tests in
  `tests/test_doc_round_bugfixes.py` (length sweep, NUL-prefixed secret,
  arbitrary share subsets, legacy-metadata shares). The existing
  advanced-features test never caught this because its secret was exactly
  32 bytes.
- **Import-time `CryptographyDeprecationWarning` leak in
  `key_management.key_manager` on `cryptography` >= 51** (found by the
  2026-12-21 quality round). `KeyManager` lacked `from __future__ import
  annotations`, so its FFDH return annotations (`dh.DHPrivateKey` /
  `dh.DHPublicKey` — deprecated aliases in `cryptography` 51) were evaluated
  at import time and every `import zyracrypt` printed an upstream FFDH
  deprecation warning library users can do nothing about. Annotations are
  now lazy strings (PEP 563), matching `key_exchange.py`. The regression
  had sailed through the existing import-hygiene test because CPython
  silently ignores the `-W error::cryptography.utils.CryptographyDeprecationWarning`
  command-line option at startup (the category module is not importable
  yet) — the test now installs a working in-process
  `warnings.simplefilter("error", CryptographyDeprecationWarning)` filter
  inside the child interpreter before the first import and also covers
  `key_manager`, so the hygiene guarantee is real again.
- **`get_available_kem_algorithms()` / `get_available_signature_algorithms()`
  crashed with a bare `AttributeError` when liboqs is absent**
  (`advanced_features/pqc_cryptography.py`): they dereferenced the `oqs`
  module that the import guard sets to `None`. Both helpers now go through
  the module's `_require_oqs()` guard and raise the same clean
  `ImportError` (`liboqs is required for PQC operations; install it via
  'pip install zyracrypt[pqc]'`) as every other PQC entry point.

### Documentation
- **Docs & release round (2026-12-20)**:
  - **Every documented example now actually runs.** A new example-accuracy
    sweep executed all ~210 Python code blocks from `README.md`,
    `README_AR.md`, `docs/01`–`docs/17` (both languages) and the Sphinx
    landing pages in a fixture sandbox, plus every `zyracrypt` CLI command
    line shown in the guides. The sweep found and fixed **41 broken
    snippets across 12 files**: Python `bytes` literals may not contain
    non-ASCII characters, and 15 docs (e.g. `docs/02-basic-encryption.md`,
    `docs/04-advanced-features.md`, `docs/09-data-protection.md`) used
    Arabic text inside `b"..."` — every such snippet raised `SyntaxError`
    for anyone who copied it. Data strings now use
    `"النص العربي".encode("utf-8")` (Arabic content preserved); the four
    AES-256/ChaCha20 key examples now use a real 32-byte ASCII key
    (`ZyraCrypt-Example-Key-32-Bytes!!`, length asserted) with an Arabic
    comment stating the 32-byte requirement — previously those examples
    would ALSO have crashed at runtime with a key-length error.
  - **~90 more examples rewritten against the real API.** The same sweep
    exposed systematic docs-vs-code API drift in the older chapters
    (`docs/03`, `04`, `05`, `07`, `08`, `09`, `10`, `11`, `13`, `14`, `15`,
    the FAQ and the API reference itself): non-existent methods
    (`CompressionUnit.compress` → `compress_data`,
    `DataObfuscationUnit.obfuscate` → `obfuscate_data`,
    `DataProtectionManager.protect_data` → the real
    `prepare_data_for_encryption`/`restore_data_after_decryption` pipeline,
    `KeyGenerator.derive_key_from_password` → the real
    `derive_key_argon2`/`derive_key_scrypt`/`derive_key_pbkdf2`,
    `SideChannelGuard.constant_time_compare`/`secure_zero_memory` → the real
    instance `secure_compare` + static `ConstantTimeOperations.secure_zero`,
    `AsymmetricEncryption.generate_rsa_keypair`/`generate_ecdsa_keypair`/
    `sign_ecdsa` → `generate_rsa_key_pair`/`generate_ecc_key_pair`/`sign_ecc`,
    `ThresholdKeyPair.total_participants` → `total_shares`,
    `SecurityProfile.MODERATE` → the three real profiles,
    `SecurityLevel.LEVEL_*` → integer `security_level=`, hybrid-signature
    attribute access → the real dict keys, Shamir `share.share_data` →
    `share.value`, `SecureEnclave.secure_computation(computation_function=...)`
    → `secure_computation(function=, input_key=, output_key=)`,
    `PasswordValidator.generate_secure_password(use_symbols=...)` →
    `include_symbols=` and `validate_password()` result keys
    `strength`/`score` → the real `strength_score`/`entropy_bits`), missing
    imports (`dataclass`, `Enum`, `time`, `BlockchainCryptographyFunctions`),
    illustrative fragments made runnable, and `docs/07-api-reference.md`
    rewritten where it documented a phantom
    `KeyGenerator.derive_key_from_password` dict API plus wrong dataclass
    shapes — the reference now introspects and prints the real enums and
    dataclass fields.
  - **Steganography examples now use PNG output** — JPEG is lossy and
    destroys LSB-embedded data; the old `docs/10`/`docs/13` examples
    embedded into `.jpg` outputs whose extraction then failed with
    "No embedded data or delimiter not found".
  - Deployment examples made runnable: the Vault integration shows the
    explicit connection-failure fallback, logging handlers write to a
    created temp dir (with the production `/var/log/myapp` path noted in
    comments), and `MASTER_ENCRYPTION_KEY` usage matches the env-var flow.
  - `docs/06-examples.md`: the Flask demo no longer runs with
    `debug=True` on port 5000 (Werkzeug debugger RCE, the exact pattern
    the 2026-12-16 security round removed elsewhere) — it now shows
    `debug=False, host='127.0.0.1'`.
  - `docs/16-cli-guide.md` + Arabic mirror: stale version displays fixed —
    `zyracrypt --version` sample output said `2.2.0` and the `doctor`
    sample said `2.8.3`; both now read `2.9.0`.
  - `docs/ROADMAP-ar.md` sync: the `zyracrypt doctor` item (done
    2026-12-19) had never been checked off in the Arabic roadmap; both it
    and the new landing-page item are now marked done with full Arabic
    annotations, matching the English roadmap.
  - **Sphinx landing page Arabic toggle** (ROADMAP Week-4 item): new
    `docs/sphinx/index-ar.rst` — a full Arabic landing page (installation,
    SimpleCrypt + EncryptionFramework quickstarts, `zyracrypt doctor`,
    Arabic feature map, links to every Arabic guide) wrapped in
    `<div dir="rtl" lang="ar">`; the English landing page gained a
    `Language: English | العربية` toggle and the furo sidebar an «العربية»
    section; site still builds warning-free under `sphinx -W`.
  - **Example-accuracy re-sweep (2026-12-21 release round)**: every Python
    code block in `README.md`, `README_AR.md` and `docs/00`–`docs/18` plus
    every `zyracrypt` CLI command block was executed against the installed
    package — **297 Python + 8 CLI blocks, 0 failures** (3 justified skips:
    two long-running server demos and one liboqs-gated example). Two files
    the 2026-12-20 sweep had not covered deeply (`docs/12-troubleshooting.md`,
    `docs/18-comprehensive-code-analysis.md`) yielded **47 broken or
    drifted example blocks fixed across 10 files** (docs/01, 02, 03, 04, 11,
    12, 14, 17 EN+AR, 18): invented method names replaced with the real API
    (`generate_rsa_keypair` → `generate_rsa_key_pair` + `encrypt_rsa_oaep`,
    `compute_ecdh_shared_secret` → `derive_shared_secret_ecdh`,
    `create_deniable_container` → `create_hidden_layer`/`reveal_hidden_layer`,
    `KMSProvider.create(...)` → `LocalDevKMSProvider`, `KeyManager.create_key`
    → `generate_and_store_symmetric_key`, `SymmetricEncryption.encrypt` →
    `encrypt_aes_gcm`, `SecurityProfile.MODERATE` → `SENSITIVE`,
    `ThresholdECDSA` kwarg `share_index` → `share_id`, …), non-ASCII bytes
    literals converted to `.encode("utf-8")`, missing imports added
    (`SimpleCrypt`, `os`), continuation snippets made self-contained, an
    AEAD example that dropped its `associated_data` on decrypt (guaranteed
    `InvalidTag` for any reader), a Shamir example exceeding the 32-byte
    field limit, and the envelope-rotation example corrected to show that
    rotation issues a **new** data-encryption key (old ciphertext stays
    readable through the old wrapped key). A type-hints note was added to
    the API-reference intro documenting the 2.9.0 typing completion.

### Typing
- **Type hints completion; `mypy` clean run in CI** (ROADMAP Week-4 item,
  2026-12-20 dev round). `mypy zyracrypt` now exits clean over all 59
  modules — zero errors under `warn_return_any`, `warn_unused_ignores` and
  `warn_redundant_casts`, with the configuration living in `pyproject.toml`
  (`ignore_missing_imports` covers the optional backends liboqs/pqcrypto/
  quantcrypt/boto3/defusedxml that the code guards at runtime). All 186
  pre-existing mypy errors were fixed at the root: the 59 `no-any-return`
  findings were eliminated by typing the `timing_safe`/`cache_safe`/
  `side_channel_safe`/`power_analysis_safe` decorators and
  `SideChannelGuard.__call__` with `ParamSpec`, so decorated functions keep
  their real signatures instead of degrading to `Callable[..., Any]`; the
  rest were Optional-parameter defaults (`dict[str, Any] | None = None`
  instead of a `None` default on a required type), container annotations,
  honest `cast`s on untyped third-party returns (boto3, oqs, defusedxml)
  and two justified targeted `type: ignore[code]` comments on dynamic
  key-dispatch lines (`ECDSAThresholdSigner` sign/verify and the
  ECIES `exchange()` on a loaded key union). 100% of functions and methods
  package-wide now carry return annotations. Behaviour-preserving
  robustness fix surfaced by the typing work: PBKDF2/scrypt/Argon2 derive
  paths fail fast with a clear `ValueError` when a hand-built
  `KDFParameters` misses a required field (iterations only for PBKDF2,
  all three for Argon2/scrypt) instead of crashing inside the backend
  primitive; `encrypt_with_recommended_algorithm` raises
  `RuntimeError` on an unknown symmetric algorithm instead of silently
  returning `None`. CI gained a dedicated `mypy` job that installs the
  package with its real dependencies and runs `mypy zyracrypt`. 8 new
  tests in `tests/test_typing.py` pin the wiring contract (config + CI
  job), the no-unannotated-defs invariant, full beginner-API
  parameter/return annotations and the failure paths (the gate rejects
  un-annotated defs and Any-leaking returns). Suite: **722 passed +
  7 justified skips** (PQC/bare-env).

### Tests
- **2026-12-20 quality round** — full-suite coverage 76% → **86%**
  (missing statements 1509 → 882): `group_e2e_api` 2% → 92%,
  `group_e2e_encryption` 32% → 95%, `steganography_unit` 12% → 97%,
  `enhanced_kdf` 46% → 97%, `kms_provider` 33% → 82%. New
  `tests/test_coverage_round_2026_12_20.py` covers every KDF secure-defaults
  branch (incl. the iteration-less HKDF), `benchmark_kdf` tuning with the
  PBKDF2 iteration floor, the full `PAKEProtocol`
  registration/authentication flow (happy path, deterministic re-auth,
  wrong password, tampered records) and the group-E2E API validation
  branches (per-route 400s, message-not-found 404, base64 passthrough).
  Real-user acceptance verified by building the wheel and exercising it in
  a clean venv: import, text+file round trips, wrong-password rejection,
  all CLI commands incl. `doctor --json`, and all five `examples/` scripts.
  `pip-audit` on the clean-venv dependency tree: **no known
  vulnerabilities**; `bandit -r zyracrypt`: clean. Suite: **727 passed +
  4 skipped** (PQC auto-skips without liboqs).
- **2026-12-21 quality round** — repaired the local test environment that
  had drifted (missing `pynacl`, stale `cryptography` 44 < floor 50,
  stale `pillow`, and — the hidden one — absent `[api]`/dev extras, whose
  `importorskip` guards had silently dropped ~110 tests from every run:
  coverage figures measured without them are meaningless). With the full
  suite active again, coverage moved 86% → **90%** (missing statements
  888 → 649): `threshold_multisig` 50% → **97%** (full `MultisigManager`
  2-of-3 flow incl. persistence across instances, required-signer policy,
  timeout expiry, tamper rejection; Shamir split/reconstruct with any
  threshold subset, duplicate-x and threshold>total failure paths;
  Ed25519/ECDSA signer happy + failure paths; dataclass serialization
  round trips), `enhanced_key_manager` 70% → **99%** (create/get/rotate/
  revoke/expiry/cleanup lifecycle, wrong-master-password `InvalidTag`,
  statistics + purpose filtering, HKDF derivation), `pqc_cryptography`
  29% → 38% (every failure path reachable without liboqs — the happy
  paths remain liboqs-gated skips), `envelope_encryption_kms` 73% → 79%
  (DEK wrap/unwrap, rotation, AES-GCM/ChaCha20-Poly1305 round trips,
  tamper detection, export/import; remaining gaps are AWS-KMS paths).
  New `tests/test_coverage_round_2026_12_21.py` pins 69 of these behaviors
  (happy + failure paths each). Security review of the last five commits:
  the group-key wrap ECIES/OAEP implementation, `doctor` (no environment
  variable collection) and the typing round all pass the adversarial
  look; `pip-audit` on the package's declared dependency set (requirements
  floors): **no known vulnerabilities**. Real-user acceptance in a clean
  venv from the built wheel: import, `SimpleCrypt` text + 512 KiB file
  round trips, wrong-password rejection (`WrongPasswordError`), CLI
  `encrypt-text`/`decrypt-text` round trip + wrong-password error +
  `doctor` self-tests, and all five `examples/` scripts. Suite: **808
  passed + 6 justified skips** (PQC auto-skips without liboqs); ruff,
  black (CI scope) and mypy (59 modules) clean. No PyPI release in this
  round (3/3 owns releases).


## [2.8.3] — 2026-12-19

### Tests
- **Docstring doctests now run in CI and in the suite** (ROADMAP item):
  every `Example:` in the `SimpleCrypt` docstrings (class, `__init__`,
  bytes/text/file round trips, `generate_password`/`generate_key`) and in
  the CLI module docstring (a real `python -m zyracrypt.cli` subprocess
  round trip incl. the exit-code-1 wrong-password path) is executable and
  verified: `pytest --doctest-modules zyracrypt/simple.py zyracrypt/cli.py`
  passes (11 examples). A new guard test `tests/test_docstring_doctests.py`
  runs the same examples inside the regular suite and asserts a minimum
  count so the examples cannot silently disappear; `ELLIPSIS` is enabled
  project-wide via `doctest_optionflags`. Suite: 634 passed + 4 skipped.

### Documentation
- **Sphinx API documentation site** (`docs/sphinx/`): a furo-themed site
  with an autodoc-driven API reference covering all 48 modules across the
  six subpackages plus the top-level API, a landing page (badges,
  installation, both quickstarts, feature map), and viewcode source links.
  Optional backends (liboqs, pqcrypto, flask, pillow, boto3, ...) are
  mocked during the build so the generated reference is identical on any
  machine; the build completes with zero warnings. The site builds in a
  new `docs` job in CI (HTML artifact uploaded) and is published to
  GitHub Pages at **https://alqudimi.github.io/ZyraCrypt/** from the new
  `gh-pages` branch.

### CI
- **Coverage report artifact + coverage badge** (ROADMAP item): the test job
  now also emits `coverage.xml` and `htmlcov/` and uploads them as a
  `coverage-report` artifact (7-day retention, from the Python 3.12 run).
  A new `coverage-badge` job (runs after the test job on pushes to `main`)
  generates a shields-style SVG from the report via the new
  `ci/coverage_badge.py` and pushes it to the `badges` branch — created
  orphan-style when missing, updated idempotently (no-op when unchanged),
  never touching the `gh-pages` Sphinx site. The README/README_AR Coverage
  badge points at the SVG on that branch, so the project's real coverage is
  visible at a glance. The generator accepts both Cobertura attribute
  shapes (integer `lines-covered`/`lines-valid` and the older float
  `line-rate`), clamps percentages to 0-100, maps coverage to color bands
  at 90/75/60/40, and exits non-zero on missing, malformed, empty, or
  attribute-less reports — pinned by 30 new tests in
  `tests/test_coverage_badge.py` covering the happy path (including an
  end-to-end run against a genuine pytest-cov report), every failure path,
  and a `ci.yml` wiring contract. Suite: 664 passed + 4 skipped, coverage
  84%.

## [2.8.2] — 2026-12-18

### Fixed
- **`SoftwareEnclaveSimulator.attest()` crashed with `AttributeError`**
  (`advanced_features/secure_enclave_mpc.py`): the attestation signature
  was computed via `hashlib.hmac.new(...)`, but `hashlib` has no `hmac`
  attribute — every attestation call failed and the whole method body was
  unreachable. It is now `hmac.new(...)` (module imported).
- **`HybridPQCEngine` never detected modern `pqcrypto` releases** (`advanced_features/hybrid_pqc_enhanced.py`): the availability probe imported pre-1.0 scheme names (`pqcrypto.kem.kyber1024`, `pqcrypto.kem.mceliece8192128`), while pqcrypto ≥ 1.0 renamed them to the NIST spellings (`ml_kem_*`, `mceliece_*`) — so `PQCRYPTO_AVAILABLE` stayed `False` and the engine raised `RuntimeError` even with the library installed. The probe now tries both spellings, the KEM/DSS handles are wrapped in adapters that normalise `keygen/encaps/decaps` (≥ 1.0) vs `generate_keypair/encrypt/decrypt` (pre-1.0), and `ml_dsa_87` is loaded as the signature scheme when `dilithium5` is absent — hybrid signatures are now genuinely post-quantum instead of falling back to the hash placeholder.
- **Hybrid key exchange at security level 256 was broken** (`advanced_features/hybrid_pqc_enhanced.py`): the ephemeral ECDH key was generated on secp384r1 for any non-P256 level, while the recipient deserialised the ephemeral public key against the configured curve (secp521r1) — a point-not-on-curve `ValueError` before any secret existed. The ephemeral curve now follows `security_config.classical_curve` exactly; both sides agree at all three levels (pinned by tests).
- **IBE serialization dropped `created_at`** (`advanced_features/ibe_cryptography.py`): `IBEMasterKey.from_dict` and `IBEPrivateKey.from_dict` silently replaced the persisted timestamp with a fresh one. It is restored when present in the payload (older exports without the field keep the previous behaviour).

### Tests
- 43 new tests raise total coverage from 78% to 84% (`core_cryptography`
  stays 100%): `tests/test_ibe_enclave_coverage_2026_12_18.py` covers the
  IBE system end-to-end (setup, deterministic per-identity key extraction,
  randomized encrypt/decrypt round trips including Arabic payloads,
  identity-mismatch and tampering rejection, serialization round trips,
  the `IBEKeyManager` lifecycle and missing-state errors) and the enclave
  simulation (key generation, encrypt/decrypt round trips with fresh
  nonces, deterministic signing, child-key derivation, attestation shape
  and binding, seal/unseal with foreign-blob rejection, key deletion and
  usage counters, the MPC Shamir share/reveal flow, and the
  `SecureEnclaveManager` registry, attestation-verification and MPC
  computation registry). `tests/test_hybrid_pqc_coverage_2026_12_18.py`
  runs the hybrid engine against a real pqcrypto backend (pqcrypto ≥ 1.0
  now detected — see the fix above; the file skips cleanly without the
  library, which CI now installs): hybrid exchange + decapsulation agree
  on all three secrets at every security level (the level-256 regression),
  fresh-ephemeral randomization, real ML-DSA-87 sign/verify with
  tamper rejection, structurally-broken-input behaviour, and the
  side-channel helpers. pip-audit in an isolated venv: no known
  vulnerabilities in the full `.[dev]` tree; the sandbox `urllib3` was
  upgraded to 2.8.1 (PYSEC-2026-4175). Real-user verification: the built
  wheel installs in a clean venv, imports, round-trips SimpleCrypt text
  and file, passes the CLI smoke test and every `examples/` script plus
  `cli_demo.sh`.

## [2.8.1] — 2026-12-17

### Fixed
- **`BruteForceProtection.get_remaining_attempts()` self-deadlock**
  (`advanced_features/security_hardening.py`): the method acquired the
  class's non-reentrant `threading.Lock` and then called
  `is_locked()`, which acquires the same lock again — every call hung
  forever, which deadlocked `SecurityHardeningManager.check_authentication`
  on the first failed login. The lock is now a `threading.RLock`
  (semantics unchanged for all other methods).
- **Group E2E API `POST /api/groups/<id>/members` returned HTTP 500**
  (`advanced_features/group_e2e_api.py`): the key-distribution payload
  contains raw `bytes` (`encrypted_group_key`, `iv`, `tag`, `temp_key`)
  which Flask's `jsonify` cannot serialize. The route now passes the
  payload through `_encode_binary_data`, which also learns to recurse
  into nested dicts. Pinned by a full API route test using Flask's
  test client.
- **`SecureLogger` crashed on a bare filename**
  (`advanced_features/security_hardening.py`):
  `os.makedirs(os.path.dirname("security.log"))` raised
  `FileNotFoundError` because `dirname` is empty for paths without a
  directory component. The directory is now created only when one is
  present.

### Tests
- 51 new tests (`tests/test_security_round_2026_12_17.py`) raise total
  coverage from 70% to 78% (`core_cryptography` stays at 100%): the
  brute-force lockout cycle, the integrity-protected logger (0600
  permissions, tamper detection, wrong-key rejection, bare-filename
  regression), input validation and anomaly monitoring, the GCM-backed
  power-masking roundtrip (fresh nonce, tamper and wrong-key
  rejection), constant-time primitives and cache-safe table lookup,
  secure memory zeroization, steganography embed/extract with the
  capacity guard, the local KMS lifecycle (encrypt/decrypt with
  context-bound AAD, wrap/unwrap, rotation semantics), the envelope
  DEK lifecycle and KEK re-wrapping, all eight `EnhancedKDF`
  algorithms plus password hashing and pepper rotation, and the Group
  E2E HTTP surface (health, create/add-member/send/decrypt/history/
  key-export/remove plus the 400/404/500 error paths). The
  optional-extra hygiene gate now skips cleanly when the `api` extra
  is installed instead of failing on the environment.

### Security
- **Weekly automated security audits in CI (`pip-audit` + `bandit`)** —
  new `.github/workflows/security.yml`: Mondays 03:00 UTC plus
  on-demand dispatch and on changes to the workflow, `pyproject.toml`
  or `zyracrypt/**`. `pip-audit` scans the full installed dependency
  tree (runtime + dev — currently clean: cryptography 51.0.1, pynacl
  1.6.2, argon2-cffi 25.1.0, defusedxml 0.7.1, pillow 13.0.0, pytest
  floor 9.0.3); `bandit` runs SAST over `zyracrypt/` using the new
  `[tool.bandit]` config in `pyproject.toml`, with the report uploaded
  as a workflow artifact. Pinned by `tests/test_security_gate.py`
  (gate clean, detector still fires, workflow wiring intact).
- **All 17 bandit findings fixed, not suppressed** (1 high, 6 medium,
  9 low): the Group E2E demo API no longer runs Flask with
  `debug=True` (the Werkzeug debugger allows arbitrary code execution)
  and defaults to `127.0.0.1` instead of binding all interfaces;
  `DataTypeManager` XML parsing now goes through `defusedxml`
  (XXE-safe — new runtime dependency `defusedxml>=0.7.1`);
  `SideChannelProtection` dummy and power-masking AES operations use
  AES-GCM with fresh nonces instead of ECB (the power-masking call
  now returns `(nonce, ciphertext, tag)`); `SecurityHardeningManager`
  builds its default log path via `tempfile.gettempdir()` instead of
  a hardcoded `/tmp/security.log`; three silent `try/except/pass`
  blocks became explicit `contextlib.suppress` (best-effort chmod,
  fsync and quantcrypt probing); an `assert` in the PSI flow became
  an explicit `ValueError` (asserts vanish under `python -O`); the
  four B105 hits on algorithm-identifier enums
  (`"shamir_secret_sharing"` and friends) carry justified inline
  `# nosec B105` comments. `bandit` and `pip-audit` join the `dev`
  extra so local runs match CI exactly.

### Documentation
- Security guide (`docs/08`) gains an automated-audits section:
  what the weekly CI job runs and the equivalent local commands.

## [2.8.0] — 2026-12-16

### Added
- **`FernetEnvelope` (`zyracrypt.fernet_compat`) — Fernet-compatible
  envelope, the first open ROADMAP item: produce and consume genuine
  `cryptography.fernet` tokens.** Every cryptographic operation is
  delegated to `cryptography.fernet.Fernet` itself, so tokens are
  spec-exact and interoperable in both directions (AES-128-CBC with
  PKCS7 padding + HMAC-SHA256, encrypt-then-MAC, fresh IV and UTC
  timestamp per token). On top of the raw Fernet surface the envelope
  adds `key_from_password(password, *, salt=None, scrypt_n=2**14,
  scrypt_r=8, scrypt_p=1)` — deterministic memory-hard scrypt
  derivation returning the base64url key *and* the salt (a fresh
  random salt per call unless one is passed) — plus `extract_timestamp
  (token)`, which returns a timezone-aware UTC `datetime` instead of
  the raw integer seconds recent `cryptography` releases expose, and
  raw 32-byte key material acceptance in `__init__` (encoded to the
  base64url form automatically). Failure semantics are deliberately
  identical to `cryptography.fernet`: wrong key, tampering, malformed
  tokens and expired/negative TTLs all raise
  `cryptography.fernet.InvalidToken`, so existing Fernet error
  handling keeps working unchanged. Covered by 40 new tests in
  `tests/test_fernet_compat.py` (happy: str/raw-key round trips,
  empty/unicode/1 MiB payloads, fresh-token uniqueness, both interop
  directions, timestamp extraction; failure: wrong key, tampering,
  truncation, garbage and empty tokens, expired and negative TTL via a
  self-validated backdated-token fixture, bad key lengths, bad
  salt/password/argument types, weak scrypt cost). Documented in
  `docs/07-api-reference.md`, the README/README_AR feature tables, and
  `examples/fernet_interop.py`.

### Fixed
- **`FernetEnvelope.key_from_password` now enforces SimpleCrypt's
  password policy** — an empty password raises `ValueError` and a
  `UserWarning` is emitted for passwords shorter than 8 characters
  (previously accepted silently). Pinned by three new tests in
  `tests/test_fernet_compat.py`.
- **`FileEncryptionManager` containers are now length-prefixed instead
  of newline-delimited** — the old framing corrupted roughly 12% of
  round trips, because random IVs and GCM tags legitimately contain
  `0x0A` bytes that the `readline()`-based parser treated as field
  separators. The new container packs the algorithm name, IV and tag as
  4-byte big-endian length-prefixed fields and raises a clear
  `ValueError` on malformed or truncated containers. Old newline
  containers were already unrecoverable in the corrupted cases, so no
  migration path is needed. Covered by 10 tests in
  `tests/test_file_container_round.py`, including a 20-random-key
  regression loop that fails against the old framing.

### Security
- **Dependency audit clean; pytest floor raised to `>=9.0.3`** —
  pip-audit flagged PYSEC-2026-1845 against pytest 9.0.x (fixed in
  9.0.3), so the dev extra now prevents installing the vulnerable
  range. The full zyracrypt dependency tree re-audits clean
  (cryptography 51.0.1, pynacl 1.6.2, argon2-cffi 25.1.0,
  pillow 13.0.0).

### Documentation
- **Every documented example re-executed against the shipped 2.8.0
  API; one broken example fixed.** `docs/06-examples.md`'s
  `SecureFileSystem` called a nonexistent
  `KeyGenerator.derive_key_from_password` and assumed a dict return —
  rewritten to the real `KeyManager.derive_key_from_password(password,
  salt, "Argon2")` with a caller-held salt. `docs/07-api-reference.md`:
  the `FileEncryptionManager` section now uses the real signatures
  (`input_filepath`/`output_filepath`), documents the length-prefixed
  container format and its `ValueError`/`InvalidTag` failure
  semantics, and `key_from_password` documents the password policy;
  `docs/10` gains a container-format callout. New guide chapter:
  `docs/04-advanced-features.md` §8 on `FernetEnvelope` (interop in
  both directions, raw keys and TTL, when-not-to-use table).

## [2.7.0] — 2026-12-15

### Added
- **`SimpleCrypt.encrypt_stream(reader, writer, *, algorithm=None, chunk_size=None)`**
  and **`SimpleCrypt.decrypt_stream(reader, writer)`** — the first open
  ROADMAP item: a beginner-friendly convenience wrapper over
  `StreamingEncryption` that reuses the instance's password. Streams are
  ZCS v1 messages (fresh scrypt key per stream under a random
  per-message salt, independently authenticated chunks, constant
  memory), so very large files no longer need to be buffered — while
  failures surface as SimpleCrypt's usual exceptions: wrong password or
  tampering raises `WrongPasswordError`, malformed streams raise
  `CorruptedDataError` (mirroring `decrypt_bytes`). Optional
  `algorithm` (`"aes-256-gcm"`/`"chacha20-poly1305"`) and `chunk_size`
  (1 byte – 64 MiB) passthrough; non-stream arguments fail with a clear
  `TypeError`. Covered by 17 new tests in
  `tests/test_simplecrypt_streaming.py` (happy: BytesIO/file-handle
  round trips, both algorithms, multi-chunk, empty input, non-seekable
  readers, cross-compatibility with
  `StreamingEncryption.from_password`, fresh salt per stream; failure:
  wrong password, tampered chunk, truncated and garbage streams,
  missing `read()`/`write()`, invalid options).

### Fixed
- **Streaming decryption failure boundary documented and pinned** — the
  docstrings of `SimpleCrypt.decrypt_stream` and
  `StreamingEncryption.decrypt_stream` (plus the streaming sections of
  `docs/17-simplecrypt-guide.md` and `docs/17-simplecrypt-guide-ar.md`)
  over-promised "no partial output": in reality every chunk is written
  only *after* it authenticates, so on a mid-stream tamper/truncation
  the writer legitimately already holds the plaintext of the chunks
  verified before the failure, while a wrong key fails on the first
  chunk and leaves the writer empty. The docs now state this precisely
  (discard the writer's contents whenever the call raises; decrypt to a
  temporary file and rename only on success) and six new contract tests
  in `tests/test_simplecrypt_streaming.py` and
  `tests/test_streaming_round.py` pin the boundary so it cannot drift
  silently. Behavior itself is unchanged — only the documentation was
  wrong. Also corrected `tests/test_simplecrypt_streaming.py`'s
  `HEADER_LEN` constant to the real 43-byte password-mode header
  (27 fixed + 16 scrypt salt), so its tamper/truncation fixtures hit
  the exact bytes their names claim.

### Documentation
- **docs/07 API reference accuracy pass (release round)** — the
  `SimpleCrypt.decrypt_stream` entry still carried the old "no partial
  output" wording (in Arabic, which the previous round's Latin-script
  search missed); it now states the real boundary (unverified plaintext
  is never written; chunks verified before a mid-stream failure are
  already in the writer — discard writer output when the call raises)
  and the `StreamingEncryption` section intro/`decrypt_stream` entry
  were sharpened the same way. Both `SimpleCrypt` streaming entries now
  carry "**منذ 2.7.0**" version annotations, matching the file's
  existing "since X.Y.Z" convention.
- Full docs verification for the release: all 20 executable doc
  examples pass (`verify_doc_examples.py`), streaming + rotation claims
  re-verified against live code, 218/219 doc imports resolve (the one
  known failure is the intentionally-absent `flask` extra, which was
  installed temporarily to confirm the `group_e2e_api` example and then
  removed again).

## [2.6.0] — 2026-12-14

### Added
- **`SecureKeyStore.rotate(key_id, new_key=None, *, expiration_days=None, keep_history=1)`** —
  key-rotation helper for the JSON keystore: atomically replaces a key's
  material (temp file + `os.replace`, so an interrupted rotation cannot
  corrupt the store), keeps a bounded history of previous versions so
  data encrypted under the old material stays decryptable during the
  re-encryption migration window (`keep_history`, default 1), preserves
  the key length when generating fresh material, and can update the
  expiration policy per rotation. Returns version metadata (no key
  material). New `get_key_version(key_id, version)` retrieves current or
  historical material; `list_keys()` now reports the version. Works on
  stores written by older versions (entries without `version`/`history`
  fields). Covered by 24 new tests in `tests/test_key_rotation_round.py`
  (happy paths: auto/explicit rotation, bounded history, migration
  window, persistence, legacy files; failure paths: unknown key, empty
  or non-bytes material, invalid `keep_history`/`expiration_days`,
  unavailable or non-int versions).

### Fixed
- **`SecureKeyStore.get_key_version` now enforces expiration on the current
  version** (same check as `get_key`): an expired key could previously be
  fetched through the version path, silently bypassing the expiration
  policy. Historical versions stay retrievable regardless of expiration —
  they exist for the bounded re-encryption migration window.
- **`SecureKeyStore.rotate` is now atomic in memory too** — it previously
  mutated the in-memory entry before persisting, so a failed save (disk
  full, permissions) left memory holding the new material while the file
  still held the old one; the rotation is now committed only after the
  store is successfully written, and retries cleanly afterwards.
- **`SecureKeyStore` validates the store file on load** — a corrupted or
  tampered keystore (invalid JSON or a non-object top level) now fails
  fast with a clear `ValueError` naming the file instead of a raw
  `JSONDecodeError` or confusing downstream failures.
- Development dependency `pytest` upgraded to 9.0.3+ (PYSEC-2026-1845);
  the runtime dependency tree (`cryptography`, `pynacl`, `argon2-cffi`,
  `pillow`) is clean under `pip-audit`.

### Tests
- **+15 tests** — 6 hardening tests for the `SecureKeyStore` fixes above
  (expired current version rejected via `get_key_version`, historical
  versions kept for migration while expired, failed-save rollback with
  retry, corrupted and non-object store files) and 9 streaming guard
  tests in `tests/test_streaming_round.py` (chunk-count ceilings on
  encrypt/decrypt, per-chunk length-prefix tampering below the tag and
  beyond the header `chunk_size`, unknown header kdf/algorithm ids,
  partial-output cleanup on `encrypt_file` failure, both
  `_remove_quietly` paths). `core_cryptography/streaming_encryption.py`
  is now covered 100% (236/236 statements); the only uncovered core
  lines left are the liboqs-conditional import/init. Suite: 421 passed
  + 3 justified skips.

### Documentation
- **Completed the public docstring surface** — every public module,
  class, method, function and `__init__` in the package now carries a
  Google-style docstring (117 missing docstrings written across 38
  modules, including Args/Raises sections for parameterised APIs);
  `D100`–`D107` were removed from the ruff ignore list so the CI lint
  gate now enforces docstring presence.
- **Streaming documentation verified by execution** — all 14 documented
  `StreamingEncryption` examples/claims in `docs/04-advanced-features.md`
  §7 and `docs/07-api-reference.md` were executed and confirmed
  (metadata keys, `kdf` values, final-chunk semantics for empty and
  exact-multiple inputs, tamper/truncation errors, partial-output
  cleanup, weak-password warning, hash-identical 1.5 MiB round trip).

## [2.5.0] — 2026-12-13

### Added
- **Chunked streaming encryption (`StreamingEncryption`)** — encrypt or
  decrypt unbounded files and streams with constant memory (default 1 MiB
  chunks, 1 byte to 64 MiB selectable) in a new self-describing `ZCS v1`
  wire format. Every chunk is an independent AES-256-GCM or
  ChaCha20-Poly1305 envelope: its 12-byte nonce is derived per chunk via
  HKDF-SHA256 under a fresh random 16-byte seed, and its AAD binds the
  full header, the chunk index and the final-chunk flag — so tampering,
  reordering, substitution and truncation (even down to the bare header)
  fail with the new `StreamAuthenticationError` / `StreamFormatError`
  instead of yielding partial plaintext. Two key modes: raw 256-bit key,
  or `from_password` (scrypt n=2**14/r=8/p=1 with a fresh random salt
  stored per message). `encrypt_stream`/`decrypt_stream` need only
  `read`/`write` (non-seekable, short-reading streams supported);
  `encrypt_file`/`decrypt_file` stream through fixed-size buffers and
  remove partial output on failure. Exported from `zyracrypt` and
  `zyracrypt.core_cryptography`. Covered by 33 new tests
  (`tests/test_streaming_round.py`): round trips for both algorithms and
  key modes, tiny/exact-multiple/empty sizes, short readers, metadata,
  option validation, and the full tamper/reorder/remove/truncate/
  trailing-data/cross-mode attack matrix.

## [2.4.0] — 2026-12-12

### Security
- **Audit-log verification is now constant-time** —
  `SecureLogger.verify_log_integrity()` compared HMAC hexdigests with a
  plain `!=`, allowing a timing side channel for an attacker who can
  write log lines; it uses `hmac.compare_digest` now (behavior
  unchanged: valid log → True, any tampering → False).
- **Audit log files are created with `0600` permissions** —
  `SecureLogger.log_security_event` previously opened the file with the
  process umask (commonly 0644), so security events written to the
  default `/tmp/security.log` were world-readable; the file is now
  opened `0600` via `os.open` and existing files are tightened on every
  write.
- **PBKDF2 master-key derivation hardened from 100000 to 600000
  iterations** for new `SecureKeyStorage` keystores (OWASP 2023
  recommendation for PBKDF2-HMAC-SHA256). The count is persisted in a
  new `master.kdf.json` per keystore; keystores created before this
  release (salt file without a params file) keep deriving with 100000
  so their stored keys remain decryptable — no data loss on upgrade.
  Covered by `tests/test_quality_round.py` (fresh/legacy/authoritative/
  invalid-count/re-open paths).
- **pip-audit sweep**: cryptography 51.0.1, pynacl, argon2-cffi and
  pillow (the runtime dependency set) show no known vulnerabilities;
  setuptools (build-time only) was found vulnerable at < 84.1.0, so the
  `build-system` floor is raised to `setuptools>=84.1.0`.
- **Clean-venv consumer test executed for 2.3.1**: built sdist+wheel,
  installed the wheel into a fresh `python -m venv`, verified
  `import zyracrypt`, SimpleCrypt text + binary-file round trips, the
  `zyracrypt` CLI (`version`, `encrypt-text`, `benchmark`) and all three
  `examples/` scripts (`quickstart.py`, `file_encryption.py`,
  `key_management_demo.py`) — all green.

### Added
- **`zyracrypt benchmark` CLI command** — measures real AES-256-GCM vs
  ChaCha20-Poly1305 throughput on the host machine: encrypt/decrypt of a
  random `--size`-byte buffer for `--iterations` cycles per algorithm,
  fresh nonce per operation, round trip verified before timing starts.
  `--json` prints a machine-readable report; invalid usage (`--size 0`,
  oversized values, …) exits with code 2. The helper
  `zyracrypt.cli.run_cipher_benchmark(size, iterations)` is reusable from
  Python. Documented in docs/15 (new quick-benchmark section), docs/16
  (EN + AR, command table + exit-code semantics), README/README_AR
  quickstarts; covered by `tests/test_benchmark_round.py` (human table,
  JSON structure, four usage-error paths, helper happy/failure paths).
- **`Makefile`** — `make test` (pytest), `make lint` (the exact CI gates:
  ruff on the package + black on the two gated modules), `make build`
  (sdist + wheel), plus `make check` and `make clean`; mirrors the
  AGENTS.md maintenance cycle. Covered by `make -n` plan tests.
- **20 more tests** (`tests/test_quality_round.py`,
  `tests/test_coverage_round3.py`): security-fix regression paths
  (constant-time HMAC compare, 0600 log permissions, keystore KDF
  versioning) and previously uncovered failure branches — SimpleCrypt
  constructor/byte-container validation, unknown ZC1 version, missing
  decrypt target, CLI interactive password prompt (success + empty),
  `main()` KeyboardInterrupt and ValueError handlers, defensive hash
  check. Coverage: `simple.py` 95% → 100%, `cli.py` 93% → 99% (one
  defensive guard unreachable without corrupting a cipher);
  `core_cryptography` fully covered — every module at 100% except the
  six import-time-only fallback lines of `enhanced_algorithm_manager`.

## [2.3.1] — 2026-12-11

### Fixed
- **`SecurityHardeningManager` audit-log integrity crashed with
  `AttributeError`** — the `SecureLogger` integrity chain called
  `hashlib.hmac.new(...)`, an attribute that does not exist, so every
  `report_security_event` write and every `verify_log_integrity()` call
  failed. It now uses the real `hmac` module. New
  `tests/test_doc_round_bugfixes.py` covers the write path and the
  tamper-detection path (valid log verifies `True`, edited log verifies
  `False`). Found while executing documentation examples for this release.
- **`SecureKeyStorage` crashed on first use** — `__init__` derived the
  master key (writing `master.salt`) before calling
  `_ensure_storage_directory()`, so constructing `EnhancedKeyManager` with
  a fresh, non-existent `storage_path` raised `FileNotFoundError`. The
  directory is created before any file is written now, with a round-trip
  test (create key on a fresh nested path, retrieve, salt stability across
  re-open). Also found by doc-example execution.

### Documentation
- **Every `from zyracrypt…` import in `docs/` and the READMEs is now
  verified against the live package** (211 statements, 210 auto-checked +
  1 multi-line block executed manually). The sweep exposed 20 broken
  examples, all repaired: `docs/18` alone carried 17 fabricated snippets
  (`PasswordKDF`, `EnhancedKeyManager` via the package root,
  `EnvelopeEncryption`, `ThresholdMultisig`/`SecureMPC`, `HybridPQC`,
  `SecurityHardening`, `MemoryEncryption`, `GroupE2E`, `CryptoAuditLog`,
  `BlockchainCrypto`, `IBE`, `SecureDeletion`, `Steganography`,
  `PostQuantumCryptography`, …) — each replaced with executed code against
  the real classes and methods.
- **docs/04 §5 and docs/06 example 5 rewritten**: the group end-to-end
  examples imported a nonexistent `GroupE2EManager`; they now demonstrate
  the real `GroupE2EEncryption` lifecycle (create → encrypt/decrypt →
  add/remove member) including the verified key-rotation semantics (member
  removal bumps `key_version`, pre-rotation messages raise `ValueError`,
  non-member encryption raises `ValueError`).
- **docs/05 PQC honesty pass**: Kyber/Dilithium examples moved from the
  placeholder `PostQuantumCryptographyUnit` (which returns dummy material
  such as `b"dummy_public_key"`) to the real liboqs-backed
  `PQCKeyEncapsulation` / `PQCDigitalSignature`, with the clear-`ImportError`
  guard documented.
- **docs/07 API reference corrections**: `EnhancedKDF` enum members fixed
  (`argon2i`, `hkdf_sha256` were missing; nonexistent `MODERATE` profile
  removed), fresh salt per call documented; `PasswordValidator` signatures
  corrected; `EnvelopeEncryptionManager.rotate_key` returns a single
  `WrappedKey` (not a tuple); `HybridPQCEngine` documents the liboqs
  requirement (`RuntimeError` without it) and the real `SecurityLevel`
  dataclass; `PostQuantumCryptographyUnit` explicitly marked as a
  placeholder pointing to the real PQC classes; new `GroupE2EEncryption`
  API section; new note distinguishing the two `EnhancedKDF` classes and
  the per-instance pepper behaviour of the revived `enhanced_kdf` module.
- Suite: 322 passed + 3 justified skips (4 new regression tests in
  `tests/test_doc_round_bugfixes.py`).

### Fixed (lint round, carried from Unreleased)
- **`ECDSAThresholdSigner.generate_keypair/sign/verify` crashed with
  `NameError`** — the methods referenced an undefined `default_backend()`
  (and the module-level `backend=` argument is optional in modern
  `cryptography`). The backend argument is now simply omitted; covered by a
  full sign/verify round-trip test including tamper rejection.
- **`key_management/enhanced_kdf.py` was unimportable** — `EnhancedKDF`
  decorated methods with `@side_channel_safe` / `@timing_safe` without
  importing them, so any import raised `NameError` (the module had no
  importers, hiding the break). The decorators are imported now, and
  `EnhancedKDF.derive_key` is tested (determinism, unique per-instance
  pepper, unsupported-algorithm/short-salt failures).
- **`advanced_features/group_e2e_encryption.py` was unimportable since the
  2.1.0 layout migration** (same pre-2.1.0 `encryption_system.src.*` imports
  as `SecureMessagingProtocol`, fixed earlier) — now uses in-package relative
  imports; group create/add-member paths are tested.
- **`advanced_features/pqc_cryptography.py` no longer crashes on import**
  when liboqs is absent — the hard `import oqs` became an availability probe
  and constructors raise a clear `ImportError` ("install zyracrypt[pqc]")
  instead of a `ModuleNotFoundError` at import time.
- Five bare `except:` clauses narrowed to `except Exception:` (they would
  previously swallow `KeyboardInterrupt`/`SystemExit`).

### Changed
- **Codebase-wide lint cleanup (ROADMAP Week-1 item)**: ~3,300 lines of
  mechanical cleanups — whitespace hygiene, import sorting, 100+ unused
  imports removed, pyupgrade rewrites (`Optional[X]` → `X | None`,
  `typing.List` → `list`, …) and every line wrapped to the 100-column limit.
  No behavioural changes intended; the suite and a module-by-module import
  sweep were rerun after each step.
- **Docstring style unified across all six subpackages** (Google convention,
  enforced by ruff `D` rules): every docstring summary now sits on the first
  line, ends with terminal punctuation, and is followed by a blank line
  before the description. `from __future__ import annotations` added where
  pyupgrade rewrites could otherwise crash on `None`-fallback names.
- **The CI lint job is now a real gate** — the `|| true` fallbacks were
  removed, so `ruff check zyracrypt` and `black --check` failures fail CI;
  the test job installs ruff and runs the new `tests/test_code_hygiene.py`
  (package-wide ruff gate + every-module import sweep, with planted-violation
  and optional-extra failure paths). New `tests/test_lint_round_fixes.py`
  (17 tests) proves the fixes above.

## [2.3.0] — 2026-12-10

### Security
- **`VersionedEncryption` no longer ships the data-encryption key next to the
  ciphertext** — `encrypt()` previously returned the random DEK in plaintext
  inside the encrypted_data dict, so anyone holding the "encrypted" dict
  could decrypt. `encrypt()` now accepts an optional `wrapping_key`: the DEK
  is wrapped with AES-256-GCM under HKDF-SHA256(wrapping_key) and the
  envelope carries only `wrapped_key`. `decrypt()` unwraps with the same key
  (wrong/tampered key → `InvalidTag`; missing key → `ValueError`).
  Calling `encrypt()` without a wrapping key keeps the legacy in-process
  behaviour (plaintext `key` field) but now emits a `UserWarning`.
  `migrate_encrypted_data()`/`batch_migrate()` accept and propagate the
  wrapping key. New `tests/test_envelope_wrapping.py` (12 tests) covers
  both algorithms' happy/failure paths, per-message DEK freshness, tamper
  detection, and migration of wrapped envelopes.

### Fixed
- **Legacy v1 envelopes encrypted by this same module are decryptable again**
  — `_decrypt_v1` compared the envelope's `algorithm` field against the
  algorithm *name* (`aes-256-gcm`) while `encrypt()` stores the registry
  *id* (`aes-256-gcm-v1`); id-tagged envelopes failed with
  "Unsupported legacy algorithm". Both identifiers are accepted now.
- Documentation examples corrected/updated: docs/04 versioned-encryption
  guide now demonstrates the wrapping-key envelope flow (with a key-
  management warning paragraph) and passes the wrapping key through
  migration; docs/18 overview example matches. docs/04 also documents that
  `check_migration_needed` evaluates the status snapshot embedded in the
  envelope.
- **`SecureMessagingProtocol` is importable again** — the module still
  imported its collaborators from the pre-2.1.0 `encryption_system.src.*`
  top-level layout, so any import failed with `ModuleNotFoundError: No
  module named 'encryption_system'`. It now uses in-package relative
  imports; the wrong five-element return annotation of `send_message` was
  corrected to the four values actually returned (ephemeral public-key PEM,
  IV, ciphertext, tag). Verified with a full ephemeral-ECDH send/receive
  round trip, tamper rejection and ephemeral-key freshness tests.
- **Deprecation warnings for legacy algorithms now actually fire** — in
  `VersionedEncryption._decrypt_v2` the DEPRECATED branch was unreachable
  (`is_algorithm_allowed` treats DEPRECATED as allowed), so decrypting data
  encrypted with a deprecated algorithm silently succeeded and the old
  `print` never ran. Status handling is now explicit: DEPRECATED decrypts
  but emits a `DeprecationWarning` naming the replacement algorithm;
  PROHIBITED/unknown algorithms raise `ValueError` as before.
- Documentation examples corrected against the live API: nonexistent
  `KeyStorageLevel.HIGH_SECURITY`/`CRITICAL` members and `metadata.key_type`
  replaced with the real enum members and `metadata.algorithm`
  (docs/03, docs/06, docs/07); `algorithm_name`/`deprecation_reason`
  attributes, dict-style `context` access and `migrate_encryption()`
  replaced with the real `name`/`replacement_algorithm` attributes,
  `deserialize_context()` usage and `migrate_encrypted_data()` (docs/04);
  nonexistent `AlgorithmAgilityManager`/`encrypt_with_version`/
  `migrate_algorithm` replaced with `create_versioned_encryption()` +
  `create_migration_manager()` (docs/18). docs/04 section 4 gained a
  "deprecation/prohibition behaviour on decrypt" subsection.

### Added
- **Coverage-round tests** — `tests/test_coverage_gaps.py` (16 tests):
  registry helpers (`get_migration_path` replacement/rules/unknown),
  `create_context` guards (unknown/prohibited), unsupported cipher names
  and format versions on encrypt/decrypt, migration-target resolution via
  a declared replacement, migration-needed snapshot semantics
  (prohibited/expired/not-expired), and the PQC-unavailable guards of
  `EncryptionFramework.encrypt_hybrid`/`decrypt_hybrid`.
  `algorithm_agility_versioning` coverage 91% → 99%.
- **Coverage-round 2 tests** — `tests/test_coverage_round2.py` (53 tests):
  `EncryptionFramework` hybrid encrypt/decrypt round trip through the
  placeholder PQC unit plus its PQC-unavailable / PQC-init-failure /
  PQC-import-failure branches; `EnhancedAlgorithmManager` quantum-resistant
  candidate scoring (non-QR penalty), IBE, PQC-hybrid, ChaCha20 and
  comparison-fallback paths; `AlgorithmRegistry.list_algorithms_by_type`,
  the legacy ChaCha20 plaintext-key warning path and the migration
  "no suitable target" guard; `PlausibleDeniability` type guards and the
  invalid-padding-with-valid-MAC rejection; `CryptoSuiteRegistry`
  double-initialization guard; and the previously 0% modules
  `SecureMessagingProtocol`, `TamperResistantDataStructures` (hash chain +
  Merkle tree/proof), `BlockchainCryptographyFunctions`,
  `CryptographicAuditLog` and the whole `data_protection` package.
  Every `core_cryptography` module is now ≥96% covered (five at 100%);
  total coverage 51% → 55%; suite 298 passed + 3 justified skips.
- **Release-round documentation pass** — docs/07 API reference gained a
  full Algorithm Agility section (factory functions, `VersionedEncryption.encrypt`/
  `decrypt` with the `wrapping_key` envelope contract, deprecation/
  prohibition behaviour on decrypt, migration manager and registry helpers,
  verified example); docs/18 sections 30/31 rewritten to the real APIs
  (`TamperResistantDataStructures` hash chain + Merkle tree,
  `SecureMessagingProtocol` ephemeral-ECDH round trip — both examples
  verified against the live API); README.md and README_AR.md gained an
  Algorithm-agility feature-matrix row and a verified wrapping-key
  envelope snippet in the classic quick start.

### Changed
- **Library diagnostics go through `warnings`/`logging`, not `print()`**
  (ROADMAP Week-1 item). Library modules no longer write diagnostics to
  stdout/stderr; the CLI is unchanged. Concretely:
  - `EnvelopeEncryptionManager` emits a `RuntimeWarning` when AWS KMS is
    configured but unreachable and it falls back to a local master key
    (previously a bare `print`).
  - `MemoryEncryptionUnit.encrypt_memory_region`/`decrypt_memory_region` emit
    a `RuntimeWarning` stating that data is returned unmodified.
  - `AlgorithmAgility` migration results are logged via `logging` (INFO on
    success, ERROR on failure); `PostQuantumCryptographyUnit` placeholder
    messages and the multisig load error use module loggers
    (`logger.exception` for the latter).
  - New `tests/test_diagnostics_hygiene.py` (16 tests) guards this with a
    repo-wide "no `print(` in library modules" scan plus happy/failure-path
    tests for every converted site.

## [2.2.0] — 2026-12-03

### Security
- **Dependency floors raised to patched releases** (pip-audit findings):
  `cryptography>=50.0.0` (fixes PYSEC-2026-2141/35/3552/3553/3554 and
  GHSA-537c-gmf6-5ccf) and `pillow>=13.0.0` on Python >=3.11 /
  `pillow>=12.3.0` on Python 3.10 (pillow 13 needs 3.11; dozens of PYSEC/CVE
  fixes in 12.1.1–13.0.0). `requirements.txt` mirrors the floors.
- **`PlausibleDeniability` hidden layer is now authenticated** — the hidden
  payload was encrypted with plain AES-CBC and silently decrypted to garbage
  when tampered with. It now uses HKDF-SHA256 to split the caller key into
  encryption + MAC subkeys, a fresh random IV per call, and HMAC-SHA256 over
  `IV || ciphertext` verified with a constant-time compare before unpadding.
  **Wire-format change** (now `fake | iv | ct | mac`): re-encrypt any data
  produced by 2.1.0's `create_hidden_layer`. This compatibility-affecting
  hardening is why 2.2.0 is a minor bump rather than a patch.
- **Legacy finite-field DH no longer leaks `CryptographyDeprecationWarning`
  at import time** — `key_management.key_exchange` suppresses the upstream
  warning, and calling any legacy DH API now emits ZyraCrypt's own
  `DeprecationWarning` recommending ECDH. ECDH path is unchanged.

### Fixed
- **Documented exceptions are importable from the top level** —
  `from zyracrypt import WrongPasswordError, CorruptedDataError` now works
  as the SimpleCrypt guide documents (previously only importable from
  `zyracrypt.simple`).
- `examples/file_encryption.py` runs standalone: with no argument it creates
  a sample file and demonstrates the encrypt/decrypt round trip (previously
  exited with code 2 when called without arguments).

### Added
- **Comprehensive test suite for `core_cryptography`** — new
  `tests/test_core_cryptography.py` with 81 tests covering
  `AlgorithmManager`, `CryptoSuiteRegistry` (`CryptoVersion`, `CryptoSuite`,
  `EnvelopeHeader`, `CryptographicEnvelope` binary format) and
  `PlausibleDeniability`. Every public API is exercised on both the happy
  path and the failure path (invalid key lengths, unknown suites/versions,
  truncated or corrupt envelopes, wrong-key reveal, tamper rejection).
  Module coverage: `algorithm_manager` 58% → **100%**,
  `crypto_suite_registry` 0% → **99%**, `plausible_deniability` 16% →
  **100%** (the single missed line is an unreachable defensive guard).
- Coverage hardening: `tests/test_security_hardening.py` (import hygiene
  under `-W error`, ECDH round-trips, legacy-DH deprecation behaviour,
  hidden-layer tamper detection per segment, dependency-floor checks) and
  `tests/test_core_coverage.py` (symmetric failure paths, framework auto /
  invalid-type / hybrid-guard / custom-asymmetric paths, and the
  `EnhancedAlgorithmManager` recommendation engine: 0% → **87%**).
  `symmetric_encryption` now **100%**, `encryption_framework` **83%**,
  `key_exchange` **100%**.
- Real-user validation: package built (`python -m build`), installed into a
  clean venv, and exercised end-to-end — import, SimpleCrypt text/bytes/file
  round-trips, CLI encrypt/decrypt (file + text mode), and all
  `examples/` scripts.

## [2.1.0] — 2026-12-03

### Fixed
- **Package structure (critical):** the published wheel installed six
  top-level packages (`core_cryptography`, `key_management`, ...) instead of
  a single `zyracrypt` package, so the documented `import zyracrypt` failed
  after `pip install zyracrypt`. Everything now lives under
  `zyracrypt/.*` — no global namespace pollution.
- **`EncryptionFramework.decrypt_hybrid` (real bug):** the symmetric key was
  sliced to the length of the IV (12 bytes) instead of the actual key length,
  which made hybrid PQC decryption always fail. A `symmetric_key_length`
  parameter (default 32) now matches the encryption side.
- **Hybrid key derivation:** shared KEM secrets are now stretched through
  HKDF-SHA256 instead of raw truncation.
- **`add_custom_*_algorithm`:** custom decrypt/key-generation callables are
  now actually stored (previously discarded with a `print` note), plus
  `list_custom_algorithms()` / `remove_custom_algorithm()` helpers.
- Old test scripts silently swallowed failures (`return False` inside
  `except`); failures now surface as real test errors.
- PQC-dependent test auto-skips when `liboqs` is not installed.
- Removed duplicate/contradictory `setup.cfg` metadata (single source of
  truth: `pyproject.toml`).
- `__pycache__` artifacts removed from version control.

### Added
- **`SimpleCrypt`** — beginner-friendly, password-based authenticated
  encryption (AES-256-GCM + scrypt, self-describing versioned `ZC1` container,
  per-message random salt + nonce). API: `encrypt_text`, `decrypt_text`,
  `encrypt_bytes`, `decrypt_bytes`, `encrypt_file`, `decrypt_file`,
  `generate_password`, `generate_key`; errors: `WrongPasswordError`,
  `CorruptedDataError`.
- **Command-line interface `zyracrypt`** — installed automatically via the
  package entry point: `encrypt`, `decrypt`, `encrypt-text`, `decrypt-text`,
  `keygen`, `generate-password`, `hash`, `info`, `version` (safe hidden
  password prompt when `-p` is omitted).
- `get_version()` helper; unified author metadata
  (Abdulaziz Mohammed Alqudimi <abodx1234freey@gmail.com>).
- 45+ new tests: SimpleCrypt round-trips/unicode/tamper/wrong-password/file
  API, CLI end-to-end, package integrity (clean `import zyracrypt`,
  no namespace pollution), framework regression tests for the fixes above.
- Documentation: rewritten README (EN + new Arabic README_AR), CLI guide,
  SimpleCrypt guide, CHANGELOG, CONTRIBUTING, SECURITY, CODE_OF_CONDUCT,
  SUPPORT, ROADMAP, AGENTS.md (for AI coding agents), runnable `examples/`.
- CI (pytest matrix 3.10–3.13 + lint) and release-to-PyPI GitHub Actions
  workflows; issue/PR templates; Dependabot; CODEOWNERS.

### Changed
- Minimum supported Python: **3.10** (the code already used `X | None`
  annotations; the previously declared 3.8 support was incorrect).
- LICENSE copyright updated to the maintainer's name.

## [2.0.2] — (previous PyPI release)

Maintenance release on PyPI (pre-restructure).

## [2.0.0] — major feature release

Core cryptography, key management, post-quantum, threshold signatures, MPC,
secure enclaves, steganography, blockchain cryptography and the 16-guide
documentation set.

## [1.0.0] — initial release

Initial public release with core encryption and key management.
