# ZyraCrypt Roadmap 🗺️

> 🌐 Arabic translation: [ROADMAP-ar.md](ROADMAP-ar.md) — snapshot as of
> 2026-12-08; this English file remains the source of truth.

This file drives the continuous-improvement program. Every scheduled
maintenance session picks the next unchecked item, implements it fully
(code + tests + docs), and appends a line to the **Progress Log** at the
bottom. Items are grouped into weekly themes but may be done in any order
that makes sense.

Priority legend: 🔴 must · 🟠 should · 🟢 nice-to-have

## Week 1 — consolidation & hardening

- [x] 🔴 Restructure into a single `zyracrypt` package (fix `import zyracrypt` for pip users)
- [x] 🔴 Fix `decrypt_hybrid` key-length bug + HKDF derivation
- [x] 🔴 Add `SimpleCrypt` + CLI, 45+ tests, full docs set, CI/CD, v2.1.0 release
- [x] 🟠 Increase pytest coverage of `core_cryptography` to 90%+ (algorithm_manager, crypto_suite_registry, plausible_deniability)
- [x] 🟠 Replace remaining `print()` diagnostics inside library modules with `warnings`/`logging` (7 modules converted; CLI untouched; `tests/test_diagnostics_hygiene.py` scans the whole package for regressions; also fixed the unreachable DEPRECATED-warning branch in `VersionedEncryption._decrypt_v2`)
- [x] 🟠 Suppress or remove deprecated finite-field DH (FFDH) code path in `key_management/key_exchange.py` (CryptographyDeprecationWarning on import)
- [x] 🟠 Add `pyupgrade`/`ruff` cleanups; unify docstring style across subpackages (done 2026-12-10: ruff set E/F/W/I/N/UP/D with a curated ignore list, Google convention; see CHANGELOG Unreleased + progress log)
- [x] 🟢 Add a `Makefile` with `make test lint build` targets (done 2026-12-11: `make test`, `make lint` mirroring the exact CI gates — ruff on the package + black on the two gated modules — plus `make check` and `make clean`; `make -n` plan tests in `tests/test_benchmark_round.py`)

## Week 2 — new capabilities (user-visible features)

- [x] 🔴 `zyracrypt benchmark` CLI command + `docs/15` benchmarks update (done 2026-12-11: real AES-256-GCM vs ChaCha20-Poly1305 throughput, fresh nonce per op, round-trip verified before timing; `--size`/`--iterations`/`--json`; usage errors exit 2; quick-benchmark section added to docs/15 and full command section to docs/16 EN+AR; README quickstarts updated; tests in `tests/test_benchmark_round.py`)
- [x] 🔴 Streaming encryption API for very large files (chunked AES-GCM / ChaCha20 — no full-file buffering) (done 2026-12-12: `StreamingEncryption` in `core_cryptography/streaming_encryption.py` — `ZCS v1` self-describing wire format, per-chunk HKDF-SHA256 nonces under a fresh 16-byte message seed, AAD binds header+chunk index+final flag so tampering/reordering/substitution/truncation (even to the bare header) all fail loudly; raw 256-bit key and scrypt password modes; `encrypt_stream`/`decrypt_stream` (read/write only, non-seekable OK) + `encrypt_file`/`decrypt_file` with partial-output cleanup; 33 tests in `tests/test_streaming_round.py`; docs/04 §7 guide + docs/07 API reference + README feature rows; exported from `zyracrypt`)
- [x] 🟠 Key rotation helper: `SecureKeyStore.rotate(...)` with re-encryption of stored keys (done 2026-12-13: `rotate(key_id, new_key=None, *, expiration_days=None, keep_history=1)` — atomic store rewrite (temp file + os.replace), bounded previous-version history for the re-encryption migration window via the new `get_key_version(key_id, version)`, key length preserved on auto-rotation, optional per-rotation expiration update, legacy store files supported; 18 tests in `tests/test_key_rotation_round.py` covering happy + failure paths; docs/03 rotation guide + docs/07 API reference updated)
- [x] 🟠 `SimpleCrypt.encrypt_stream(reader, writer)` convenience wrapper on top of streaming (done 2026-12-14: `encrypt_stream(reader, writer, *, algorithm=None, chunk_size=None)` + `decrypt_stream(reader, writer)` on `SimpleCrypt` — delegates to `StreamingEncryption.from_password` with the instance's password, so streams are ZCS v1 messages with a fresh scrypt key per stream and independently authenticated chunks; failures surface as SimpleCrypt's usual `WrongPasswordError`/`CorruptedDataError` (mirroring `decrypt_bytes`), non-stream arguments raise a clear `TypeError`; 17 tests in `tests/test_simplecrypt_streaming.py` covering BytesIO/file-handle round trips, both algorithms, multi-chunk and empty inputs, non-seekable readers, cross-compatibility with the module API, wrong password/tamper/truncation/garbage/arg-type failures; docs/07 entries, streaming section in docs/17 EN+AR, README/README_AR Everyone-API rows, streaming demo added to examples/file_encryption.py)
- [x] 🟢 Fernet-compatible envelope (interoperate with `cryptography.fernet`) (done 2026-12-15: `FernetEnvelope` in `zyracrypt/fernet_compat.py`, exported as `zyracrypt.FernetEnvelope` — every operation delegated to `cryptography.fernet.Fernet` so tokens are genuine and interoperable in both directions; adds scrypt `key_from_password` returning key + salt, raw 32-byte key material acceptance, and a timezone-aware `extract_timestamp`; failure semantics intentionally identical to Fernet (`cryptography.fernet.InvalidToken`); 40 tests in `tests/test_fernet_compat.py` incl. a self-validated backdated-token TTL fixture; docs/07 section, README/README_AR rows, `examples/fernet_interop.py`)

- [x] 🟠 Hybrid signing from the terminal: `zyracrypt hybrid-keygen` / `sign` / `verify` wrapping the 2.12.0 keypair-persistence API in CLI subcommands (done 2026-12-26: `hybrid-keygen --level {128,192,256} --bundle signer.zck [--public-out PATH]` stores the private half in a passphrase-encrypted 0600 bundle and publishes the public half as JSON naming curve/scheme/backend; `sign` signs the file's actual bytes into a self-describing `<file>.sig.json` with name/size/SHA-256 metadata; `verify --public ...` is fail-closed over the real bytes — exit 0/VALID only for unmodified files, INVALID/Error + exit 1 for tampered files, tampered or malformed signature documents, foreign public keys and missing files, exit 2 for usage errors; passphrases reuse the `-p`/`--password-stdin`/prompt contract; verification is level-agnostic and backend-free via the degraded-mode placeholder; cli.py doctest walks the full keygen→sign→verify→tamper flow; 21 tests in `tests/test_cli_hybrid_signing_2026_12_26.py`; docs/16 EN+AR section, docs/07, README rows, cli_demo.sh walkthrough; suite 1170 passed + 7 skipped)

- [x] 🟠 Machine-readable JSON output for the signing commands: `--json` on
  `hybrid-keygen` / `sign` / `verify` (done 2026-12-27: `hybrid-keygen --json`
  prints one summary object (bundle, public document, level, classical/pq,
  backend) instead of the three human lines; `sign --json` prints the signed
  path, signature-document path, size and SHA-256; `verify --json` prints a
  single verdict object for EVERY outcome — `{"valid": true, file, size,
  sha256, algorithm, sig_document}` exit 0, `{"valid": false, ...}` with
  `reason` (digest mismatch adds `recorded_sha256`) or `error` exit 1 — with
  the documented exit codes 0/1/2 unchanged and human output untouched
  without the flag; errors in JSON mode emit `{"error": "..."}` on stderr;
  18 backend-guarded tests in `tests/test_cli_json_output_2026_12_27.py`
  incl. text-mode-unchanged regressions and a JSON-driven end-to-end
  pipeline; docs/16 EN+AR `--json` rows + JSON samples + verdict section
  with jq recipe, docs/07, README/README_AR CLI rows, cli_demo.sh gains two
  scripted verdict checks; suite 1232 passed + 7 skipped)

## Week 3 — quality, security & docs depth

- [x] 🔴 Run `pip-audit` + `bandit` in CI (weekly scheduled job) and fix findings (done 2026-12-16: `.github/workflows/security.yml` — weekly cron Mondays 03:00 UTC + `workflow_dispatch` + push on workflow/pyproject/`zyracrypt/**` paths; `pip-audit` over the full `.[dev]` tree (clean) and `bandit` over `zyracrypt/` via new `[tool.bandit]` config with report artifacts; all 17 findings fixed rather than suppressed — 1 high: Flask demo `debug=True`; 6 medium: `0.0.0.0` bind → `127.0.0.1`, hardcoded `/tmp` log path → `tempfile.gettempdir()`, 2× ECB → AES-GCM with fresh nonces, 2× stdlib-XML parsing → `defusedxml` (new runtime dep); 9 low: 3× try/except/pass → `contextlib.suppress`, 1× assert → `ValueError`, 4× justified inline `# nosec B105` on algorithm-identifier enums; pinned by `tests/test_security_gate.py`)
- [x] 🔴 Property-based tests with `hypothesis` for SimpleCrypt round-trips (done 2026-12-17: 13 property tests in `tests/test_simplecrypt_hypothesis.py` — round-trip invariants over arbitrary binary payloads ≤4 KiB, full-unicode and Arabic-dominant text, file round-trips leaving the source untouched, streaming round-trips on both algorithms across arbitrary chunk sizes; failure-path properties pin the exact error class for every malformed input: every truncation position (CorruptedDataError below the 48-byte minimum, WrongPasswordError above), single-byte flips at every offset (CorruptedDataError for magic/version, WrongPasswordError for salt/nonce/ciphertext via GCM), every wrong password, magic-less garbage; generate_password length/alphabet contract and generate_key 256-bit freshness; fast scrypt (n=1024, r=8, p=1) keeps the suite ~7 s; hypothesis joins the dev extra and the CI test-job install; the file auto-skips without hypothesis, mirroring the PQC skip pattern)
- [x] 🟠 Sphinx API docs building in CI, published to GitHub Pages (`docs/` site) (done 2026-12-18: `docs/sphinx/` site — `conf.py` (furo theme, autodoc + napoleon + viewcode, version read from `pyproject.toml`, optional backends — liboqs/pqcrypto/flask/pillow/boto3 — mocked so the build is identical everywhere), `index.rst` landing page (badges, install, both quickstarts, feature map, links to the markdown guides) and `api.rst` documenting all 48 modules across the six subpackages plus the top-level API; builds with **zero warnings**; new `docs` job in `ci.yml` builds the site and uploads the HTML artifact; the built site is published to **https://alqudimi.github.io/ZyraCrypt/** from the `gh-pages` branch (`.nojekyll`), Pages enabled and the `pages build and deployment` workflow green)
- [x] 🟠 Arabic translations for the three new guides (16, 17, ROADMAP): [16-cli-guide-ar.md](16-cli-guide-ar.md), [17-simplecrypt-guide-ar.md](17-simplecrypt-guide-ar.md), [ROADMAP-ar.md](ROADMAP-ar.md) — English versions remain the source of truth (AR files state this at the top)
- [x] 🟠 `docs/07-api-reference.md` completion: every public class/method documented with signature + example (all 13 top-level exports now have entries: SimpleCrypt, the two SimpleCrypt exceptions, EncryptionFramework, SymmetricEncryption, AsymmetricEncryption, AlgorithmManager, PlausibleDeniability, KeyManager, KeyGenerator, SecureKeyStore, DataProtectionManager, SecureMemoryHandling; subpackage-internal helpers covered in their module sections)
- [x] 🟢 Add docstring doctest runs (`pytest --doctest-modules zyracrypt/simple.py zyracrypt/cli.py`) (done 2026-12-18: 11 executable examples added — `SimpleCrypt` class + `__init__` failure paths (`TypeError`/`ValueError`), bytes/text round trips with the exact `CorruptedDataError` messages, file round trips via `tempfile.TemporaryDirectory` asserting the `.zc` suffix and untouched originals, `generate_password` length + `ValueError` contract, `generate_key` 256-bit size; the CLI module docstring now runs a real `python -m zyracrypt.cli` subprocess round trip (encrypt-text → decrypt-text, exit code 0) plus the wrong-password exit-code-1 path; CI test job gained a "Docstring doctests" step running the exact command above; `tests/test_docstring_doctests.py` re-runs the examples inside the regular suite with minimum-count guards; `doctest_optionflags = "ELLIPSIS"` in `pyproject.toml`)
- [x] 🟢 Write the remaining public docstrings (~110 ruff D10x findings in module/class/init positions) so D10x can leave the lint ignore list (done 2026-12-13: all 117 findings closed — 22 module, 23 class, 12 method, 1 function, 2 magic-method, 57 `__init__` docstrings written with Google-style Args/Raises sections where parameters exist; `D100`–`D107` removed from the ruff ignore list so the lint gate now *enforces* docstrings; suite 388 passed + 3 justified skips)

## Week 4 — ecosystem & release polish

- [x] 🔴 Coverage badge + upload coverage report in CI (done 2026-12-19: the test job emits `coverage.xml` + `htmlcov/` and uploads them as a `coverage-report` artifact (7-day retention, Python 3.12 run); a new `coverage-badge` job runs after the test job on pushes to `main`, generates a shields-style SVG from the report via the new `ci/coverage_badge.py`, and pushes it to the `badges` branch — orphan-created when missing, idempotent no-op when unchanged, never touching the `gh-pages` Sphinx site — and the README/README_AR Coverage badges point at `raw.githubusercontent.com/Alqudimi/ZyraCrypt/badges/coverage.svg`; the generator accepts both Cobertura attribute shapes (integer `lines-covered`/`lines-valid` and float `line-rate`), clamps to 0-100, colors at 90/75/60/40 bands, and exits non-zero on missing/malformed/empty/attribute-less reports; 30 new tests in `tests/test_coverage_badge.py` cover the happy path (end-to-end against a genuine pytest-cov report), every failure path, and a `ci.yml` wiring contract; suite 664 passed + 4 skipped, coverage 84%)
- [x] 🟠 `zyracrypt doctor` command: environment diagnostics (versions, backend, openssl, liboqs presence) (done 2026-12-19: new CLI subcommand + `zyracrypt/doctor.py` with `collect_diagnostics()`/`format_diagnostics()` re-exported from the top-level package; reports Python with the supported-range verdict (below 3.10 = error, above 3.13 = warning), zyracrypt/cryptography/OpenSSL-backend versions and every hard dependency, liboqs probed via a direct `oqs` import (availability + enabled KEM/signature mechanisms) plus the api/database/email extras, and runs four real self-tests (AES-256-GCM round trip, ChaCha20-Poly1305 round trip, ECDSA P-256 sign/verify, full SimpleCrypt password round trip); `--json` prints the exact report dict; exit 0 only when every core check passed — missing optional components never fail; 26 new tests in `tests/test_doctor.py` cover the happy path and every failure path; the CI doctest step now includes doctor.py with a minimum-example guard; docs: 16-cli-guide EN+AR (incl. fixing a broken TOC anchor in both), 07-api-reference, sphinx api.rst, both READMEs, cli_demo.sh; suite 690 passed + 4 skipped)
- [x] 🟠 GitHub Pages landing page with quickstart + Arabic toggle (done 2026-12-20: new `docs/sphinx/index-ar.rst` — a full Arabic landing page with its own installation section, SimpleCrypt + EncryptionFramework quickstarts, a `zyracrypt doctor` section, Arabic prose, per-subpackage feature map in Arabic and direct links to all Arabic guides (README_AR, GUIDE_AR, 16-cli-guide-ar, 17-simplecrypt-guide-ar, ROADMAP-ar); the page body is wrapped in `<div dir="rtl" lang="ar">` via raw-HTML directives so the browser renders right-to-left; the English landing page gained a `Language: English | العربية` toggle line and the furo sidebar gained an «العربية» caption section holding `index-ar` — the Arabic page toggles back the same way; the site still builds warning-free under `sphinx -W`)
- [x] 🟠 Type hints completion; `mypy` clean run in CI (done 2026-12-20: `mypy zyracrypt` is clean over all 59 modules under `warn_return_any` + `warn_unused_ignores` + `warn_redundant_casts` with the config living in `pyproject.toml`; 100% of functions/methods package-wide now carry return annotations (186 pre-existing mypy errors fixed — 59 `no-any-return` eliminated at the root by typing the `timing_safe`/`cache_safe`/`side_channel_safe`/`power_analysis_safe` decorators and `SideChannelGuard.__call__` with ParamSpec so decorated functions keep their signatures, plus Optional-parameter defaults, container annotations, honest `cast`s on untyped third-party calls and two justified targeted `type: ignore[code]` comments on dynamic key-dispatch lines); PBKDF2/scrypt/Argon2 derive paths fail fast with a clear `ValueError` when a hand-built `KDFParameters` misses a required field (iterations-only for PBKDF2, all three for Argon2/scrypt); new `mypy` CI job installs the package with its real dependencies and runs `mypy zyracrypt`; 8 new tests in `tests/test_typing.py` pin the wiring contract (config + CI job), the no-unannotated-defs invariant, full beginner-API parameter/return annotations and that the gate actually rejects un-annotated/Any-leaking code; suite 722 passed + 7 justified skips)
- [x] 🟢 Packaging extras review; trim heavy dependencies (make `pillow` optional — only needed for steganography) (done 2026-12-21: pillow left the core `dependencies` and became the new `stego` extra (also in `all`) — LSB steganography is the only feature that uses it; `SteganographyUnit` now loads `PIL` lazily so importing `zyracrypt.specialized_security` and constructing the unit work pillow-free, while `embed_data`/`extract_data` raise a clear `ImportError` pointing at `pip install zyracrypt[stego]` instead of a bare ModuleNotFoundError; `zyracrypt doctor` moved pillow out of the hard-dependency table into the optional-extras row (`stego yes/no`, reported but never fatal, no warning — matching api/database/email); `requirements.txt` mirrors the slimmer core and gained the previously missing `defusedxml>=0.7.1` floor; CI's test job installs `stego` and the clean-install smoke test now proves the subpackage imports without pillow and the lazy guard fires with the install hint; docs refreshed in both READMEs, docs/01 (dependency table rebuilt with real floors + new extras table), docs/10 + docs/12 (stego sections), docs/14 (deployment sample), docs/16 EN+AR (doctor prose + real output sample), docs/18; new `tests/test_stego_extra.py` (14 tests: failure paths incl. a fresh-interpreter PIL-blocked import + wiring contracts), doctor/hardening tests updated to the new contract; suite 822 passed + 6 skipped, ruff / black (CI scope) / mypy clean)
- [x] 🟢 Prepare v2.2.0 release with feature summary + announcement text (released: PyPI 2.2.0, tag v2.2.0, GitHub Release with CHANGELOG-derived notes)

## Standing tasks (every session, always)

- Keep `pytest` green; keep CHANGELOG.md current; keep docs truthful.
- Watch GitHub issues; triage and answer them in the session when present.
- Re-verify `pip install zyracrypt` (from PyPI) still imports and round-trips
  after every release.

---

## Progress Log

- **2026-12-03** — v2.1.0: unified package structure (critical import fix),
  `decrypt_hybrid` bug fix + HKDF, custom-algorithm registry fix, `SimpleCrypt`
  easy API, full CLI, 45+ new tests (64 pass + 1 PQC skip), complete docs set
  (README EN/AR, CHANGELOG, CONTRIBUTING, SECURITY, SUPPORT, COC, CLI guide,
  SimpleCrypt guide, AGENTS.md, ROADMAP, examples/), CI matrix + publish
  workflow + Dependabot + templates. Released to GitHub + PyPI.
- **2026-12-03** — Week 1 coverage item done: new `tests/test_core_cryptography.py`
  with 81 tests (happy + failure paths) for `AlgorithmManager`,
  `CryptoSuiteRegistry`/envelope format and `PlausibleDeniability`; coverage of
  the three target modules now 100% / 99% / 100% (was 58% / 0% / 16%). Suite
  total: 145 passed + 1 justified PQC skip. No PyPI release (dev-only change).
- **2026-12-03** — Quality & security round: pip-audit fixes (cryptography
  >=50.0.0, pillow >=12.3/13 via markers), `PlausibleDeniability` hidden layer
  now authenticated (HKDF + HMAC-SHA256, tamper-detecting; wire format change),
  FFDH deprecation-noise fixed in `key_exchange` (item checked above),
  top-level `WrongPasswordError`/`CorruptedDataError` exports, standalone
  `examples/file_encryption.py`. Coverage: symmetric 100%, framework 83%,
  enhanced manager 0%→87%, key_exchange 100%. Real-user test green (clean venv:
  import, SimpleCrypt, CLI, all examples). Suite total: 202 passed + 1 PQC skip.

- **2026-12-03** — Docs & release round (v2.2.0): released to PyPI and tagged
  (sdist + wheel verified on PyPI JSON, clean-venv smoke test before upload,
  GitHub Release 467156604 from CHANGELOG notes, CI + publish workflows green
  on the release commit). Fixed `tests/test_package.py` version assertions to
  read pyproject.toml instead of a hardcoded number. Docs depth: completed the
  `docs/07` API-reference item — added SimpleCrypt, exceptions,
  PlausibleDeniability (v2 authenticated wire format + tamper example),
  AlgorithmManager, SecureKeyStore (with honest plaintext-hex caveat),
  DataProtectionManager and SecureMemoryHandling, all with verified examples;
  new docs/04 section 6 for plausible deniability; refreshed version strings
  in docs/00 and docs/16; fixed genuine example bugs (non-ASCII bytes
  literals in docs/09 & docs/10, broken constant-time-compare snippet in
  docs/13, wrong fence label in docs/18, missing `import os` in docs/02).
  All doc examples executed and verified (260 blocks extracted).
- **2026-12-08** — Docs & release round: no release-worthy changes since
  v2.2.0 (one docs-only commit), so PyPI stays at 2.2.0 — version bump
  intentionally skipped per rule "release only what changed". Completed the
  Week-3 Arabic-translations item: full AR versions of the CLI guide
  (16-cli-guide-ar.md), SimpleCrypt guide (17-simplecrypt-guide-ar.md) and
  ROADMAP (ROADMAP-ar.md), cross-linked from the English files; verified
  EN CLI/exit-code/hash claims against the live CLI before translating.
  Re-verified all doc examples (9/9 executable checks green) and the
  standing PyPI install check (fresh venv: import + text/file round-trip
  on zyracrypt==2.2.0). Suite: 202 passed + 1 PQC skip.
- **2026-12-08** — Week-1 diagnostics-hygiene item done: all `print()`
  diagnostics in library modules replaced with `warnings`/`logging`
  (envelope KMS fallback → `RuntimeWarning`, memory-encryption placeholders →
  `RuntimeWarning`, algorithm-agility migration/PQC placeholders/multisig
  load errors → module loggers; CLI untouched). New
  `tests/test_diagnostics_hygiene.py` (16 tests) with a package-wide
  no-print scan + happy/failure-path coverage for every converted site;
  existing `test_advanced_features.py` now asserts the KMS-fallback warning
  explicitly for both boto3-present and boto3-absent environments. Bonus
  fix surfaced by the new tests: the DEPRECATED-algorithm warning branch in
  `VersionedEncryption._decrypt_v2` was unreachable — DEPRECATED now warns
  (naming the replacement), PROHIBITED/unknown still raise `ValueError`.
  Doc accuracy pass driven by the change: fixed nonexistent
  `KeyStorageLevel.HIGH_SECURITY`/`CRITICAL` + `metadata.key_type`
  (docs/03/06/07), wrong attribute/method names in the algorithm-agility
  guides (docs/04) and a nonexistent `AlgorithmAgilityManager` example
  (docs/18); added decrypt-time deprecation/prohibition behaviour note to
  docs/04. No release (dev-only change, version stays 2.2.0 until the
  3/3 release round). Suite: 218 passed + 1 PQC skip.
- **2026-12-09** — Testing & quality round (2/3). Security review of recent
  changes surfaced a real key-management flaw: `VersionedEncryption.encrypt()`
  returned the plaintext DEK inside the encrypted_data dict. Fixed with an
  optional `wrapping_key` envelope (DEK wrapped AES-256-GCM under
  HKDF-SHA256; plaintext-key legacy path retained with a `UserWarning`),
  propagate through `migrate_encrypted_data`/`batch_migrate`; wrong/tampered
  wrapping key → `InvalidTag`, missing → `ValueError`. Also fixed
  `_decrypt_v1` rejecting its own module's id-tagged envelopes
  (name-vs-registry-id mismatch). pip-audit clean on both the live
  dependency tree and requirements.txt floors. Real-user round on a clean
  venv from the built wheel: import, SimpleCrypt text+file round trips,
  CLI (version/info/keygen/encrypt-text/decrypt-text), and all three
  examples/ scripts — 10/10 green. Coverage: new
  `tests/test_coverage_gaps.py` (16 tests) lifted
  `algorithm_agility_versioning` 91% → 99%. docs/04 rewritten to the
  wrapping-key flow + key-management warning paragraph; docs/18 synced.
  Suite: 245 passed + 3 justified skips (PQC availability). No PyPI
  release (2/3 round; 3/3 bumps and publishes).
- **2026-12-10** — Testing & quality round (2/3, second trigger). Re-ran the
  full checklist on the current tree: pytest 245+3 green on entry;
  pip-audit clean on requirements.txt floors and the installed runtime tree
  (cryptography 51.0.1, pynacl 1.6.2, argon2-cffi 25.1.0, pillow 13.0.0;
  sandbox-global aiohttp/weasyprint findings are not project dependencies);
  adversarial review of the wrapped-DEK change (HKDF domain separation,
  fresh IVs, InvalidTag, no key material in logs, getpass in CLI). Real-user
  round from a fresh `python -m build` wheel in a clean venv: import,
  SimpleCrypt text/bytes/file round trips (unicode, 10 KB payloads), wrong-
  password rejection, CLI version/info/keygen/hash/encrypt-text/
  decrypt-text round trip, all three examples/ scripts — 13/13 green.
  Coverage push: new `tests/test_coverage_round2.py` (53 tests). Found and
  fixed a real bug: `advanced_features/secure_messaging_protocol.py` was
  unimportable since the 2.1.0 layout migration (pre-2.1.0
  `encryption_system.src.*` imports) — now fixed and proven with a full
  ephemeral-ECDH send/receive round trip. core_cryptography coverage:
  encryption_framework 83% → 100%, algorithm_agility_versioning 99% → 100%,
  crypto_suite_registry 99% → 100%, plausible_deniability 95% → 100%,
  enhanced_algorithm_manager 87% → 96%; previously-0% modules
  (secure_messaging, tamper_resistant, blockchain, audit_log,
  data_protection/*) now 98-100%. Suite: 298 passed + 3 justified skips.
  CHANGELOG Unreleased section de-duplicated (two `### Fixed` headers
  merged). No PyPI release (2/3 round; 3/3 bumps and publishes).
- **2026-12-10 (02:00)** — Docs & release round (3/3): **v2.3.0 released**.
  Reviewed every change since 2.2.0 (three quality-round commits) and
  bumped minor (new `wrapping_key` envelope API). Documentation pass:
  docs/07 gained a full Algorithm Agility API section (wrapping_key
  envelope contract, decrypt status behaviour, migration manager, registry
  helpers — example verified against the live API); docs/18 sections 30/31
  replaced fabricated examples (`TamperResistantDict`, `SecureMessaging`,
  `TamperDetectedError`) with the real `TamperResistantDataStructures` and
  `SecureMessagingProtocol` APIs (verified by execution); README.md and
  README_AR.md gained an Algorithm-agility feature-matrix row and a
  verified wrapping-key envelope snippet. Release executed per AGENTS.md
  steps 10-15: pytest 298+3 green, `python -m build` (sdist+wheel),
  twine upload to PyPI, PyPI JSON verified, tag v2.3.0 + GitHub Release,
  publish.yml idempotent re-check. No new code changes in this round
  (docs + version + changelog only).

- **2026-12-10 (06:00)** — Development round (1/3): completed the Week-1
  "pyupgrade/ruff cleanups + unified docstring style" item. Lint sweep fixed
  ~3,300 lines (whitespace hygiene, import order, 100+ unused imports,
  pyupgrade rewrites, every line wrapped to ≤100 cols) and unified docstrings
  to the Google convention (summary on the first line, terminal punctuation,
  blank line before the description) — now enforced by ruff D rules with a
  curated ignore list (D10x/D200/D401; D10x tracked as a new follow-up item).
  Real bugs surfaced by the sweep and fixed: `ECDSAThresholdSigner` NameError
  (undefined `default_backend`, 3 call sites), `enhanced_kdf` NameError at
  import (decorators never imported — module was dead code),
  `group_e2e_encryption` ModuleNotFoundError (last surviving pre-2.1.0
  imports), `pqc_cryptography` hard `import oqs` → availability probe with a
  clear `ImportError`, 5 bare `except:` → `except Exception:`. A UP045
  rewrite crash on `None`-fallback names was caught by the suite and solved
  with `from __future__ import annotations`. CI lint job became a hard gate
  (`|| true` removed; test job installs ruff and runs the new
  `tests/test_code_hygiene.py` — package-wide ruff gate + every-module import
  sweep — plus 13 regression tests in `tests/test_lint_round_fixes.py`).
  Suite: 315 passed + 3 justified skips. No PyPI release (dev round;
  CHANGELOG gained an Unreleased section for the next minor).

- **2026-12-11 (02:00)** — Docs & release round (3/3): **v2.3.1 released**.
  Documentation accuracy sweep: every `from zyracrypt…` import across docs/
  and READMEs (211 statements) verified against the live package — 20 broken
  examples found and repaired (17 fabricated snippets in docs/18, e.g.
  `PasswordKDF`, `ThresholdMultisig`, `CryptoAuditLog`, `IBE`,
  `PostQuantumCryptography`; the group E2E guide/example in docs/04+06
  imported a nonexistent `GroupE2EManager` and were rewritten around the
  real `GroupE2EEncryption` with executed verification of its rotation
  semantics — member removal bumps `key_version`, pre-rotation messages and
  non-member senders raise `ValueError`). docs/05 moved Kyber/Dilithium
  examples from the placeholder `PostQuantumCryptographyUnit` (returns
  `b"dummy_public_key"` — now documented as such) to the real
  liboqs-backed `PQCKeyEncapsulation`/`PQCDigitalSignature` with the clear
  `ImportError` guard. docs/07 corrected (EnhancedKDF enums, fresh-salt +
  per-instance-pepper behaviour of the revived `enhanced_kdf`, Password
  Validator signatures, `rotate_key` single-`WrappedKey` return,
  `HybridPQCEngine` liboqs `RuntimeError`, new `GroupE2EEncryption`
  section). Executing the examples surfaced two real bugs, fixed with
  regression tests (`tests/test_doc_round_bugfixes.py`): audit-log
  integrity used the nonexistent `hashlib.hmac` (every
  `report_security_event`/`verify_log_integrity` crashed) and
  `SecureKeyStorage` crashed on first use with a fresh storage path
  (`FileNotFoundError` before the salt file). Release per AGENTS.md steps
  10-15: version 2.3.0 → 2.3.1 in pyproject.toml + `__init__.py`,
  CHANGELOG section dated 2026-12-11, pytest 322+3 green, ruff/black
  gates clean, `python -m build` (sdist+wheel), twine upload, PyPI JSON
  verified, tag v2.3.1 + GitHub Release (publish.yml idempotent re-check).
  Three atomic commits: 4ca43a5 (fix), d375e1f (docs), 9913f29 (release).
- **2026-12-11 (06:00)** — Development round (1/3): two ROADMAP items done.
  **Week 1 🟢 Makefile**: `make test`, `make lint` (mirrors the exact CI
  gates — ruff on the whole package + black on the two gated modules,
  line length 100), `make build`, plus `make check` and `make clean`;
  guarded by `make -n` plan tests. **Week 2 🔴 `zyracrypt benchmark`
  CLI command**: real AES-256-GCM vs ChaCha20-Poly1305 throughput via
  `zyracrypt.cli.run_cipher_benchmark` (fresh 256-bit key + buffer per
  run, fresh nonce per operation from the ciphers themselves, round trip
  verified before timing; `--size` default 65536 max 1 GiB,
  `--iterations` default 200 max 1000000, `--json` machine-readable
  report; usage errors exit 2 per the CLI convention). Docs: new
  quick-benchmark section in docs/15 (Arabic, executed output), full
  `benchmark` section + TOC entries in docs/16 EN+AR, README/README_AR
  quickstart lines ("all 8 commands" → "all 9 commands"). Tests: 16 new
  in `tests/test_benchmark_round.py` (table + JSON happy paths, four
  usage-error exit-2 paths, helper size/iterations validation). Suite:
  335 passed + 3 justified skips (liboqs absent). ruff + black gates
  clean. CHANGELOG Unreleased updated. No PyPI release (1/3 round).
  Atomic commits: Makefile (chore), benchmark (feat), ROADMAP (docs).
- **2026-12-12 (00:00)** — Quality & testing round (2/3). Full suite
  green after rebuilding the recycled sandbox (pynacl/argon2 reinstall,
  cryptography 51.0.1). Security review of the last five commits found
  three real findings, all fixed: (1) `SecureLogger.verify_log_integrity`
  compared HMACs with `!=` → now `hmac.compare_digest` (constant time);
  (2) audit log files inherited the umask (0644 in `/tmp`) → now opened
  `0600` via `os.open` + `fchmod`; (3) keystore PBKDF2 hardcoded at
  100000 iterations → new keystores persist 600000 (OWASP 2023) in
  `master.kdf.json` while legacy keystores (salt without params file)
  keep deriving with 100000, so no stored key breaks on upgrade.
  pip-audit: the runtime dependency set (cryptography/pynacl/
  argon2-cffi/pillow) is clean; setuptools vulnerable below 84.1.0 →
  build-system floor raised, env upgraded to 84.2.1. Consumer test:
  wheel built and installed into a fresh venv — import, SimpleCrypt
  text+file round trips, CLI (version/encrypt-text/benchmark) and all
  three `examples/` scripts green. Coverage: 20 new tests
  (`tests/test_quality_round.py` + `tests/test_coverage_round3.py`);
  simple.py 95% → 100%, cli.py 93% → 99%, core_cryptography fully
  covered. Suite: 355 passed + 3 justified skips. No PyPI release
  (2/3 round; 3/3 bumps and publishes). Atomic commits: security fixes
  (fix), coverage tests (test), ROADMAP log (docs).
- **2026-12-12 (02:00)** — Docs & release round (3/3). Changes since
  v2.3.1 reviewed (Makefile + benchmark CLI feature + security
  hardening + coverage work) → minor bump **v2.4.0**: pyproject.toml
  and `__init__.py` bumped together, CHANGELOG `[Unreleased]` promoted
  to `[2.4.0] — 2026-12-12`. Suite green first (355 passed + 3
  justified skips; the recycled sandbox needed pynacl/argon2-cffi/
  pillow 13.0.0 reinstall + editable install). sdist+wheel built
  (`twine check` PASSED), uploaded, **PyPI shows 2.4.0** (JSON API
  verified), tag `v2.4.0` pushed and the GitHub Release created via the
  API (publish.yml runs idempotently behind it). Docs accuracy sweep:
  all 212 `from zyracrypt…` imports re-verified — the checker's regex
  was fixed to handle RTL comments inside parenthesized imports, one
  example verified manually with the declared `api` extra installed
  (`zyracrypt[api]`, GroupE2EAPI health route → 200), and functional
  probes re-run (SimpleCrypt roundtrip, hardened keystore now
  persisting `master.kdf.json`, benchmark helper shape). Doc fixes:
  SETUP.md verification one-liner was broken Python (missing quotes);
  its irrelevant Node section replaced by a Makefile dev-workflow
  section (`make test/lint/build/check/clean`, verified against the
  Makefile targets); docs/18 GroupE2EAPI example now points to the
  canonical `pip install "zyracrypt[api]"` extra; docs/07 gained a CLI
  section documenting the new public `run_cipher_benchmark` helper
  (guide + example + API reference → 2.4.0 features 100% documented).
  ROADMAP-ar.md progress log synced (was stale at 12-08). Atomic
  commits: docs fixes (docs), progress logs (docs).
- **2026-12-12 (06:00)** — Development round (1/3). Implemented the
  first open ROADMAP item: **chunked streaming encryption** for very
  large files. New `StreamingEncryption` (`core_cryptography/
  streaming_encryption.py`, exported from `zyracrypt`) with the `ZCS v1`
  self-describing format: fixed header (magic/version/kdf/algo/chunk
  size/16-byte nonce seed) + independently authenticated chunks. Chunk
  nonces come from HKDF-SHA256(key, salt=seed, info=index) so the same
  key never reuses nonce material across messages; each chunk's AAD
  binds the header, its index and the final flag, and the stream always
  ends with a final chunk (empty on exact-multiple inputs), so
  tampering, reordering, substitution and truncation — including down
  to the bare header and trailing-data smuggling — raise the new
  `StreamAuthenticationError`/`StreamFormatError` instead of producing
  partial plaintext. Raw 256-bit key and `from_password` scrypt modes
  (fresh salt per message). `encrypt_stream`/`decrypt_stream` work on
  any blocking reader/writer (short reads accumulated, non-seekable
  OK); `encrypt_file`/`decrypt_file` never buffer the whole file and
  remove partial output on failure. 33 new tests
  (`tests/test_streaming_round.py`) cover round trips (both algorithms,
  key modes, tiny/exact-multiple/empty sizes, 1.5 MiB file hash
  compare), option validation, and the full attack matrix. Adversarial
  probe: malicious 4 GiB chunk length field is rejected before any
  allocation. Suite: 388 passed + 3 justified skips. Docs: docs/04 §7
  guide, docs/07 API-reference section, README/README_AR feature rows,
  CHANGELOG Unreleased entry. No PyPI release (1/3 round; 3/3 bumps
  and publishes). Atomic commits: feature (feat), docs + ROADMAP
  (docs).

- **2026-12-13 (02:00)** — Docs & release round (3/3). **Released v2.5.0
  to PyPI** (minor bump: new streaming feature): version 2.4.0 → 2.5.0 in
  `pyproject.toml` + `zyracrypt/__init__.py`, CHANGELOG `[Unreleased]`
  promoted to `[2.5.0] — 2026-12-13`, suite green (388 passed + 3
  justified skips), `python -m build` + `twine check` PASSED, uploaded
  and verified at pypi.org/pypi/zyracrypt/json, tag `v2.5.0` pushed,
  GitHub Release created via API (publish.yml ran automatically and
  completed successfully — idempotent upload skipped as expected), CI
  green on the release commit. **Docs depth per ROADMAP item "write the
  remaining public docstrings": all 117 remaining ruff D10x findings
  closed** (22 module / 23 class / 12 method / 1 function / 2 magic /
  57 `__init__` docstrings, Google style with Args/Raises sections),
  and `D100`–`D107` removed from the ruff ignore list — the lint gate
  now enforces docstring presence (still green). **Example accuracy
  re-verified by execution**: 14 documented StreamingEncryption
  examples/claims from docs/04 §7 + docs/07 executed and confirmed
  (meta keys, kdf values, empty/exact-multiple final chunk, tamper →
  StreamAuthenticationError, truncation → explicit error, partial
  output removed on failure, UserWarning on weak passwords, 1.5 MiB
  hash-identical round trip); doc-import checker 216/217 (single
  failure is the intentionally-absent flask extra, example verified in
  an earlier round). CHANGELOG gained an `[Unreleased]` Documentation
  section. Atomic commits: release (chore(release)), docstrings + gate
  (docs), progress logs (docs).

- **2026-12-13 (06:00)** — Development round (1/3). Implemented the
  first open ROADMAP item: **key-rotation helper** for the JSON
  keystore. New `SecureKeyStore.rotate(key_id, new_key=None, *,
  expiration_days=None, keep_history=1)`: atomically replaces a key's
  material (the store file is written to a temp file and moved with
  `os.replace`, so an interrupted rotation cannot corrupt the
  keystore), keeps a bounded history of previous versions
  (`keep_history`, default 1) so data encrypted under the old material
  stays decryptable during the re-encryption migration window, preserves
  the key length when generating fresh material, and can update the
  expiration policy per rotation. Companion `get_key_version(key_id,
  version)` retrieves current or historical material; `list_keys()`
  reports versions; stores written by older versions (entries without
  `version`/`history`) keep working. Returns version metadata without
  key material. Validation: unknown key, empty/non-bytes material,
  negative/bool `keep_history`, non-positive `expiration_days`, and
  unavailable/non-int versions all raise clear TypeError/ValueError.
  Tests: 18 new in `tests/test_key_rotation_round.py` (happy: auto and
  explicit rotation, bounded history, migration window, persistence
  across reopen, no temp-file leftovers, legacy files; failure: every
  validation branch). Suite: 406 passed + 3 justified skips. Docs:
  docs/03 rotation guide gains the simple-store rotation subsection
  (with the safe-migration rule), docs/07 API reference documents
  `rotate` + `get_key_version` with a migration example,
  CHANGELOG `[Unreleased]` Added entry. No PyPI release (1/3 round).
  Atomic commits: feature (feat), docs + ROADMAP (docs).

- **2026-12-14 (00:00)** — Quality round (2/3). Security review of the
  newest changes (`git log -5`) found and fixed three `SecureKeyStore`
  weaknesses: (1) `get_key_version` bypassed the expiration policy for
  the current version — it now applies the same check as `get_key`
  (historical versions stay retrievable for the migration window);
  (2) `rotate` mutated the in-memory entry before persisting — a failed
  save left memory holding the new material while the file still held
  the old one; the rotation is now committed only after a successful
  write (atomic in memory too, retry-safe); (3) the store file is
  validated on load — corrupted/tampered keystores (invalid JSON or a
  non-object top level) fail fast with a clear `ValueError` instead of
  a raw `JSONDecodeError`. `pip-audit`: the runtime dependency tree is
  clean (`cryptography` 51, `pynacl` 1.6.2, `argon2-cffi` 25.1,
  `pillow` 13); dev `pytest` upgraded to 9.0.3+ (PYSEC-2026-1845).
  Real-user test: wheel + sdist built, installed in a clean venv —
  import, `SimpleCrypt` round trips (text/binary/file), CLI
  `encrypt-text`/`decrypt-text` round trip, and all three `examples/`
  scripts pass. Coverage: 9 new streaming guard tests in
  `tests/test_streaming_round.py` (chunk-count ceilings via a patched
  `_MAX_INDEX`, per-chunk length-prefix tampering, header kdf/algorithm
  id validation, partial-output cleanup on `encrypt_file` failure,
  `_remove_quietly` both paths) push
  `core_cryptography/streaming_encryption.py` to 100%; the only
  uncovered core lines left are the liboqs-conditional import/init in
  `enhanced_algorithm_manager.py` (same skip category as the PQC
  tests). Suite: 421 passed + 3 justified skips; `ruff` and `black`
  gates green. CHANGELOG `[Unreleased]` gained a Fixed section. No PyPI
  release (2/3 round).

- **2026-12-14 (02:00)** — Docs & release round (3/3). **Released
  v2.6.0 to PyPI** (minor bump: the `SecureKeyStore.rotate` feature).
  Reviewed the changes since v2.5.0 (`git log v2.5.0..HEAD` +
  pypi.org/pypi/zyracrypt/json): one feature (rotation), one security
  fix round, docstring/docs work -> minor. Bumped the version in
  `pyproject.toml` and `zyracrypt/__init__.py` together (2.6.0), turned
  the CHANGELOG `[Unreleased]` into `[2.6.0] — 2026-12-14` and added a
  Tests section (+15, streaming 100%). pytest green before building
  (421 passed + 3 justified skips), ruff + black gates green. Built the
  sdist + wheel, uploaded with twine, verified
  pypi.org/pypi/zyracrypt/json shows 2.6.0 (2 files), tagged `v2.6.0`,
  pushed main + tag, created the GitHub Release via the API (id
  480668993); the `publish.yml` workflow ran on the release and
  succeeded (idempotent — skipped the already-uploaded version). Docs
  accuracy: all 14 documented `StreamingEncryption` claims re-verified
  by execution; the doc import checker reports 218/219 (the single
  failure is the intentionally absent flask extra, documented in
  docs/18); the `docs/03` rotation example executed end to end and
  every claim asserted (versions, migration window, expiration update,
  `keep_history=0`, persistence); `docs/07` API reference updated for
  the unified expiration enforcement of `get_key_version` and `docs/03`
  gained the expiry/migration rule note (both folded into the release
  commit). No code changes this round (docs + release only). Atomic
  commits: release (chore(release)), progress logs (docs).

- **2026-12-14 (06:00)** — Development round (1/3). Implemented the
  first open ROADMAP item: **`SimpleCrypt.encrypt_stream` /
  `decrypt_stream`** — a beginner-friendly streaming wrapper over
  `StreamingEncryption`. `encrypt_stream(reader, writer, *,
  algorithm=None, chunk_size=None)` delegates to
  `StreamingEncryption.from_password` with the instance's password, so
  every stream is a ZCS v1 message: fresh scrypt key per stream under a
  random per-message salt, independently authenticated chunks, constant
  memory. `decrypt_stream` translates failures into SimpleCrypt's usual
  beginner contract — wrong password/tampering -> `WrongPasswordError`,
  malformed stream -> `CorruptedDataError` (mirroring
  `decrypt_bytes`); non-stream arguments raise a clear `TypeError`.
  Optional `algorithm`/`chunk_size` passthrough (AES-256-GCM default,
  1 byte-64 MiB chunks); the instance's ZC1 scrypt options intentionally
  do not affect the streaming path (documented). Tests: 17 new in
  `tests/test_simplecrypt_streaming.py` (happy: BytesIO/file-handle
  round trips, both algorithms, multi-chunk + empty inputs,
  non-seekable readers, cross-compatibility with the module API, fresh
  salt per stream; failure: wrong password, tampered chunk, truncated
  and garbage streams, missing read()/write(), invalid options). Suite:
  438 passed + 3 justified skips; ruff + black gates green. Docs:
  docs/07 API reference entries with examples, "Streaming large files"
  section in docs/17 EN+AR, README/README_AR Everyone-API rows now
  mention streams, streaming demo added to
  `examples/file_encryption.py` (executed standalone: both round trips
  verified). CHANGELOG `[Unreleased]` Added entry. No version bump and
  no PyPI release (1/3 round).

- **2026-12-15 (00:00)** — Quality round (2/3). Security review of the
  newest changes (`git log -5`, the 1/3 streaming wrappers) caught a
  misleading safety claim: the `decrypt_stream` docs (both
  `StreamingEncryption` and the `SimpleCrypt` wrapper) promised "no
  partial output", but a chunk is written *after* it authenticates, so
  on mid-stream tampering/truncation the writer legitimately already
  holds the plaintext of the chunks verified before the failure (a
  wrong key still fails on chunk 0 and leaves the writer empty —
  verified with a live probe). The docstrings and the streaming
  sections of docs/17 EN+AR now state the real boundary (discard
  writer contents when the call raises; decrypt to a temp file and
  rename only on success), and 6 new contract tests in
  `tests/test_simplecrypt_streaming.py` +
  `tests/test_streaming_round.py` pin it (also corrected the wrapper
  tests' `HEADER_LEN` to the real 43-byte password-mode header).
  Coverage: the last uncovered core_cryptography lines — the optional
  advanced-features import block and PQC wiring in
  `enhanced_algorithm_manager.py` — are now exercised by injecting
  dummy top-level modules and reloading the module (state restored
  afterwards), taking `core_cryptography` to 100% across all nine of
  its modules. `pip-audit`: `pytest` 9.0.2 → 9.2.0 (PYSEC-2026-1845);
  the rest of the dependency tree is clean. Real-user test: wheel +
  sdist rebuilt and installed into a clean venv — import, `SimpleCrypt`
  round trips (text + file), CLI `encrypt-text`/`decrypt-text` round
  trip, and all three `examples/` scripts pass. Suite: 445 passed +
  3 justified skips; `ruff` and `black` gates green. CHANGELOG
  `[Unreleased]` gained a Fixed section. No PyPI release (2/3 round).

- **2026-12-15 (02:00)** — Docs & release round (3/3). **Released
  v2.7.0 to PyPI** (minor bump: the `SimpleCrypt.encrypt_stream`/
  `decrypt_stream` streaming wrappers from the 1/3 round). Reviewed
  `git log v2.6.0..HEAD` and the PyPI JSON (latest was 2.6.0) before
  deciding. Documentation: the docs accuracy pass caught the last
  remaining "no partial output" claim — the `SimpleCrypt.decrypt_stream`
  entry in `docs/07`, written in Arabic and therefore missed by the
  previous round's Latin-script search — corrected it plus the
  `StreamingEncryption` section intro and its `decrypt_stream` entry,
  and added "**منذ 2.7.0**" version annotations to both `SimpleCrypt`
  streaming entries (matching the file's "since X.Y.Z" convention).
  Full release verification: 20/20 executable doc examples pass (with
  `flask` temporarily installed for the `group_e2e_api` example, then
  removed again), streaming + rotation doc claims re-verified against
  live code, 218/219 doc imports resolve (the one failure is the
  intentionally-absent flask extra). Suite: 445 passed + 3 justified
  skips; ruff + black gates green; version consistency verified
  (pyproject == `__init__` == 2.7.0). Built sdist+wheel, twine-uploaded,
  PyPI shows 2.7.0; tag `v2.7.0` pushed; GitHub Release created
  (id 482079351); publish.yml triggered by the release runs green
  (idempotent skip for the pre-uploaded version). CHANGELOG
  `[Unreleased]` folded into `[2.7.0] — 2026-12-15` with a new
  Documentation section.

- **2026-12-15 (06:00)** — Development round (1/3). Implemented the
  first open ROADMAP item: Fernet-compatible envelope
  (`zyracrypt/fernet_compat.py`, exported as
  `zyracrypt.FernetEnvelope`). Every crypto operation is delegated to
  `cryptography.fernet.Fernet` (no hand-rolled primitives) — genuine
  token interop verified in both directions against the raw engine;
  added scrypt `key_from_password` (returns key + salt), raw 32-byte
  key material acceptance, and an aware-UTC `extract_timestamp`.
  Failure semantics intentionally mirror Fernet
  (`cryptography.fernet.InvalidToken`). 40 new tests
  (`tests/test_fernet_compat.py`) with a self-validated
  backdated-token fixture pinning TTL expiry. Suite: 485 passed +
  3 justified skips; ruff and black gates green. Docs: docs/07
  FernetEnvelope section, README/README_AR feature rows, CHANGELOG
  `[Unreleased]`, `examples/fernet_interop.py` (runs green). No PyPI
  release (1/3 round).

- **2026-12-16 (00:00)** — Quality round (2/3). Full suite green on
  arrival (485 passed + 3 justified skips). Security review of the
  new `FernetEnvelope` surface: `key_from_password` aligned with
  SimpleCrypt's password policy (empty → `ValueError`, <8 chars →
  `UserWarning`, 3 pinning tests); pip-audit found PYSEC-2026-1845 in
  pytest 9.0.x → dev floor raised to `>=9.0.3` (upgraded to 9.2.0),
  whole tree re-audits clean. Found and fixed a real latent bug:
  `FileEncryptionManager`'s newline-delimited container corrupted
  ~12% of round trips (random IVs/tags contain 0x0A) — replaced with
  4-byte length-prefixed fields + malformed-container `ValueError`,
  pinned by a 20-random-key regression loop. Coverage: 35 new tests
  for the biggest gaps outside core_cryptography — `KeyGenerator`
  47%→100%, `KeyManager` 60%→98%, `FileEncryptionManager` 17%→100%,
  `SecureSessionManager` 43%→100% (package total 68%→70%).
  Real-user acceptance: fresh 2.7.0 wheel installed in a clean venv —
  import, SimpleCrypt text/binary/file round trips, CLI round trip
  and the three classic examples pass; a second venv from the current
  source tree runs all four examples (incl. `fernet_interop.py`).
  Suite: 523 passed + 3 justified skips; ruff and black gates green.
  No PyPI release (2/3 round).

- **2026-12-16 (02:00)** — Docs & release round (3/3). Released
  **2.8.0**: version bump in pyproject.toml and `__init__` together,
  CHANGELOG `[Unreleased]` folded into `[2.8.0] — 2026-12-16`; suite
  523 passed + 3 justified skips on arrival (dev env reinstalled after
  a sandbox recycle: `pip install -e ".[dev]"` + build + twine);
  sdist+wheel built, twine-uploaded, PyPI shows 2.8.0 (wheel + sdist);
  tag `v2.8.0` pushed; GitHub Release created via API (id 483667670);
  publish.yml on the pushed commit runs green (idempotent skip).
  Docs accuracy round: every documented example re-executed against
  the shipped API (docs/07 Fernet block, `examples/fernet_interop.py`,
  docs/10 file-encryption flow incl. wrong-AAD `InvalidTag` and
  malformed-container `ValueError`, README quickstart) — found and
  fixed a broken `docs/06` example (`SecureFileSystem` called a
  nonexistent `KeyGenerator.derive_key_from_password` with dict-return
  semantics; rewritten to the real `KeyManager.derive_key_from_password
  (password, salt, "Argon2")` with a caller-held salt, verified incl.
  same-key re-derivation). Depth: `docs/07` FileEncryptionManager
  rewritten to the real signatures (`input_filepath`/`output_filepath`)
  with a container-format subsection (length-prefixed since 2.8.0) and
  `ValueError`/`InvalidTag` semantics; `key_from_password` now documents
  the password policy; new guide chapter `docs/04` §8 Fernet compat
  (both-direction interop, raw keys + TTL, when-not-to-use table);
  `docs/10` container-format callout; CHANGELOG gains an `[Unreleased]`
  Documentation section; ROADMAP-ar Fernet item checked off. All 6
  verified example groups pass; ruff + black CI gates green.

- **2026-12-16 (06:00)** — Development round (1/3). Implemented the
  first open ROADMAP item: weekly `pip-audit` + `bandit` CI job and
  fix findings. New `.github/workflows/security.yml` (Mondays 03:00
  UTC cron + dispatch + push on workflow/pyproject/`zyracrypt/**`
  paths): pip-audit audits the full installed `.[dev]` tree, bandit
  runs SAST over `zyracrypt/` with a new `[tool.bandit]` section in
  pyproject (no global skips — inline justified `# nosec` only) and
  uploads the report as an artifact. Local audit first: bandit found
  17 issues (1 high, 6 medium, 9 low) — all fixed for real: Flask
  demo `debug=True` removed (Werkzeug debugger RCE) + bind default
  `0.0.0.0`→`127.0.0.1`; `DataTypeManager` XML parsing switched to
  `defusedxml` (new runtime dep `defusedxml>=0.7.1`, XXE-safe);
  side-channel dummy/power-masking AES-ECB → AES-GCM with fresh
  nonces (power-masking now returns `(nonce, ciphertext, tag)`);
  hardcoded `/tmp/security.log` → `tempfile.gettempdir()`; 3 silent
  try/except/pass → `contextlib.suppress`; PSI `assert` → explicit
  `ValueError`; 4 algorithm-identifier enums got justified inline
  `# nosec B105`. `bandit`/`pip-audit` join the dev extra. New
  `tests/test_security_gate.py` pins the gate (clean run + detector
  still fires + workflow wiring). Suite: 526 passed + 3 justified
  skips; ruff + black CI gates green; pip-audit in a fresh venv:
  no known vulnerabilities. Docs: CHANGELOG `[Unreleased]` Security
  section, docs/08 automated-audits section, ROADMAP item checked
  (EN+AR). No PyPI release (1/3 round).

- **2026-12-17 (00:00)** — Quality round (2/3). Full pytest green
  (576 passed, 4 justified skips — bandit gate now runs locally too).
  pip-audit on a fresh-venv install of the built wheel: no known
  vulnerabilities. Real-user pass: sdist+wheel built with
  `python -m build`, wheel installed into a clean venv, then
  `import zyracrypt`, SimpleCrypt text+file roundtrip (Arabic
  included), FernetEnvelope deterministic re-derivation, wrong-password
  rejection (`WrongPasswordError`/`InvalidToken`), the `zyracrypt` CLI
  (encrypt/decrypt text+file, keygen, info, clean exit-1 on bad
  password) and all four examples/ scripts plus `cli_demo.sh` —
  everything passed. Adversarial review of the last 5 commits found
  three real defects, all fixed: `BruteForceProtection.get_remaining_
  attempts()` self-deadlocked on every call (plain `Lock` re-acquired
  by the nested `is_locked()` — now `RLock`); the Group E2E API
  add-member route always returned HTTP 500 because
  `distribute_group_key_to_new_member` embeds raw `bytes` that Flask
  `jsonify` cannot serialize (route now encodes via a `_encode_binary_
  data` that recurses into nested dicts); `SecureLogger` crashed on
  bare filenames (`os.makedirs('')`). Coverage 70% → 78% with 51 new
  tests (`tests/test_security_round_2026_12_17.py`): security
  hardening (lockout, tamper-proof logging incl. 0600 perms, input
  validation, anomaly monitoring), side-channel primitives (GCM power
  masking fresh-nonce/tamper/wrong-key, constant-time compare/select/
  zeroize, cache-safe lookup), steganography, KMS + envelope DEK
  lifecycle, all 8 EnhancedKDF algorithms, and the Group E2E HTTP
  routes via Flask's test client (`api` extra). core_cryptography
  remains 100%. ruff clean; CI black gate green; optional-extra
  hygiene gate now skips when the extra is installed. Docs: CHANGELOG
  `[Unreleased]` Fixed/Tests sections, this log (EN+AR). No PyPI
  release (2/3 round; 3/3 handles docs & release).
- **2026-12-17 (02:00)** — Release & docs round (3/3). Published **2.8.1**
  to PyPI (patch release for the 2/3 security round): `python -m build` →
  `twine upload` → confirmed 2.8.1 on PyPI → tag `v2.8.1` pushed → GitHub
  Release created («ZyraCrypt 2.8.1 — security fixes and weekly CI
  audits»); publish.yml runs on the tag and skips the already-uploaded
  version safely. Gates before release: pytest 576 passed + 4 justified
  skips, ruff clean, CI black gate green. Real-user verification from
  PyPI in a clean venv: `pip install zyracrypt==2.8.1`, import, SimpleCrypt
  text (Arabic unicode) + binary-file round trips, `WrongPasswordError`
  on a wrong key, FernetEnvelope round trip, `zyracrypt --version` → 2.8.1.
  Docs depth: `docs/07-api-reference.md` gains the missing
  `advanced_features` surface — `BruteForceProtection` (method table +
  example + RLock note), `SecureLogger` (HMAC-sealed 0600 log, bare
  filename accepted since 2.8.1), `SecurityHardeningManager` (config
  keys, method table, example), and `PowerAnalysisProtection
  .power_masking_aes_operation` with its new GCM `(nonce, ciphertext,
  tag)` return and a decrypt example — every added snippet executed and
  asserted as part of the accuracy pass; all four `examples/` scripts,
  `cli_demo.sh` and the README quickstart re-run green. Standing-task
  PyPI re-verification done. Progress log appended (EN+AR).
- **2026-12-17 (06:00)** — Development round (1/3). Week-3's first open
  item closed: **property-based tests with `hypothesis` for the SimpleCrypt
  round trips** (`tests/test_simplecrypt_hypothesis.py`, 13 tests, suite
  589 passed + 4 justified skips). The invariants: bytes/text/file/stream
  round trips hold for arbitrary binary payloads, full-unicode and
  Arabic-dominant text, both stream algorithms at arbitrary chunk sizes;
  every truncation position of a valid envelope and every single-byte flip
  raises the position-mapped error (`CorruptedDataError` for
  magic/version/format, `WrongPasswordError` for anything breaking GCM
  authentication — a malformed input can never yield wrong plaintext
  silently); every wrong password fails; garbage without the `ZC1` magic
  is rejected before key derivation; `generate_password` honours its
  length/alphabet contract and `generate_key` is 256-bit fresh. Fast
  scrypt (n=1024, r=8, p=1) keeps the property suite at ~7 s. `hypothesis`
  added to the `dev` extra and the CI test-job install line; the test
  file skips cleanly when the package is absent (PQC-style). Docs:
  CHANGELOG `[Unreleased]` Tests section, this item + log (EN+AR). No
  PyPI release (1/3 round; 3/3 handles docs & release).
- **2026-12-18 (00:00)** — Quality round (2/3). Suite green first run
  (589 → **632 passed** + 4 justified skips after the new tests). Security
  review: the last 5 commits are tests/docs/CI-only (no production code);
  `pip-audit` in an isolated venv reports **no known vulnerabilities** in
  the full `.[dev]` tree (sandbox `urllib3` upgraded to 2.8.1 for
  PYSEC-2026-4175; vtk/weasyprint findings are unrelated sandbox packages,
  not project dependencies); adversarial re-check of the earlier hardening
  fixes (RLock, `_encode_binary_data` internal-payload-only input, GCM
  power masking, SecureLogger 0600) found nothing new. Real-user test:
  wheel built and installed into a clean venv — import, SimpleCrypt text
  (Arabic) + file round trips, `WrongPasswordError`, `zyracrypt --version`,
  `info`, all four `examples/` scripts + `cli_demo.sh` pass. **Three real
  defects found and fixed by the new tests**: (1) `attest()` crashed with
  `hashlib.hmac` AttributeError (now `hmac.new`, module imported);
  (2) `HybridPQCEngine` never detected pqcrypto ≥ 1.0 (probe used the old
  `kyber1024`/`mceliece8192128` names — now tries both spellings and wraps
  KEM/DSS in release-agnostic adapters; `ml_dsa_87` loads when `dilithium5`
  is absent so hybrid signatures are genuinely post-quantum);
  (3) hybrid key exchange at level 256 raised point-not-on-curve
  `ValueError` (ephemeral ECDH curve now follows `security_config`;
  regression test pins all three levels). Also: IBE `from_dict` restores
  `created_at`. Coverage 78% → **84%** (`core_cryptography` 100%,
  ibe 25→96%, enclave 42→94%, hybrid 32→79%; `pqc_cryptography` remains
  liboqs-gated): 43 new tests across
  `tests/test_ibe_enclave_coverage_2026_12_18.py` (IBE end-to-end, enclave
  simulation, MPC Shamir flow, manager registry) and
  `tests/test_hybrid_pqc_coverage_2026_12_18.py` (real ML-KEM-768 exchange
  agreement at every level, randomized reruns, ML-DSA-87 sign/verify with
  tamper rejection; skips without pqcrypto, which joins the dev extra and
  the CI test job — abi3 manylinux wheel covers the whole matrix). Docs:
  CHANGELOG `[Unreleased]` Fixed/Tests, this log (EN+AR). No PyPI release
  (2/3 round; 3/3 handles docs & release).

- **2026-12-18** — v2.8.2 docs & release round (3/3): **released 2.8.2** to
  PyPI (wheel + sdist, verified via the PyPI JSON API), tag `v2.8.2`,
  GitHub Release with CHANGELOG-derived notes; `publish.yml` ran green and
  safely skipped the duplicate upload. Released content: the 2026-12-18
  quality-round fixes (enclave `attest()` crash, pqcrypto ≥ 1.0 detection,
  level-256 hybrid exchange, IBE `created_at`) plus the 43 coverage tests.
  Docs: **Sphinx API documentation site** added (`docs/sphinx/` — furo,
  autodoc over all 48 modules, landing page with quickstart + badges;
  zero-warning build), building in a new CI `docs` job and **published to
  GitHub Pages** at https://alqudimi.github.io/ZyraCrypt/ from the new
  `gh-pages` branch (item checked off above). Docs accuracy re-check: the
  five `docs/07` security-hardening snippets and the five README
  quickstart snippets all re-run and pass; the one dead markdown link in
  README (`docs/01-getting-start.md`) fixed. Suite 632 passed + 4 skipped.
  CHANGELOG `[Unreleased]` gained the Documentation section.

- **2026-12-18 (06:00)** — development round (1/3). Closed the first open
  item: **docstring doctest runs** (11 executable examples — see the item
  above for the full scope). Suite 634 passed + 4 skipped, ruff + black
  clean, CI doctest step green. No PyPI release (dev round; 3/3 handles
  release).


- **2026-12-19 — dev round (1/3): `zyracrypt doctor` environment
  diagnostics (Week-4 item).** New CLI subcommand `zyracrypt doctor`
  (default human-readable report, `--json` for the machine-readable dict)
  backed by the new `zyracrypt/doctor.py` module; `collect_diagnostics()`
  and `format_diagnostics()` are re-exported from the top-level package.
  The report gathers versions (Python with the supported-range verdict,
  zyracrypt, cryptography, OpenSSL backend text, pynacl, argon2-cffi,
  pillow, defusedxml), optional backends (liboqs via a direct `oqs` import
  with the enabled KEM/signature mechanisms, plus the api/database/email
  extras) and runs four real crypto self-tests: AES-256-GCM and
  ChaCha20-Poly1305 round trips, ECDSA P-256 sign/verify and a full
  `SimpleCrypt` password round trip. Missing optional components are
  informational only; any core failure flips `status` to `error` and the
  exit code to `1`, making the command an install/CI smoke test
  (`zyracrypt doctor --json | jq -e '.status == "ok"'`). 26 new tests
  (happy path + every failure path), docstring examples wired into the CI
  doctest step with a minimum-example guard, full documentation pass
  (16-cli-guide EN+AR including a broken-TOC-anchor fix, 07-api-reference,
  sphinx api.rst, both READMEs, `examples/cli_demo.sh`). Suite:
  **690 passed + 4 skipped**. No release in this round — publishing is the
  docs & release round's job (version stays 2.8.3 until then).

*(append one line per completed session — date, what, version if released)*

- **2026-12-19** — v2.8.3 docs & release round (3/3): **released 2.8.3** to
  PyPI (wheel + sdist verified via the PyPI JSON API), tag `v2.8.3`, GitHub
  Release id 488301403 with CHANGELOG-derived notes; `publish.yml` ran,
  passed the pre-upload test suite, and safely skipped the duplicate
  upload. Released content: the Sphinx API
  documentation site (live on GitHub Pages, zero-warning build), the
  docstring doctest suite wired into CI, and this round's closed item —
  **coverage report artifact + self-published coverage badge**: the test
  job emits `coverage.xml` + `htmlcov/` and uploads a `coverage-report`
  artifact (7-day retention, Python 3.12 run); a new `coverage-badge` job
  renders a shields-style SVG from the report via
  `ci/coverage_badge.py` (both Cobertura attribute shapes accepted, 0-100
  clamp, 90/75/60/40 color bands, loud failure on missing/malformed/empty
  reports) and pushes it to the new `badges` branch (orphan-created,
  idempotent no-op when unchanged, `gh-pages` untouched); README/README_AR
  Coverage badges point at the branch SVG. Docs: README extras row and the
  Arabic docs index now link the hosted Sphinx API site;
  CONTRIBUTING gained coverage instructions. 30 new tests pin the happy
  path (end-to-end against a real pytest-cov report), every failure path,
  and the `ci.yml` wiring contract. Suite: **664 passed + 4 skipped**,
  coverage 84%.

  Follow-up hardening after the first CI run surfaced three environment
  gaps (tag `v2.8.3` re-pointed at the fix commit `c63343a` — package
  code byte-identical, release recreated): (1) the badge job's
  orphan-branch path pushed `origin badges` without adding the remote —
  fixed; (2) the badge e2e test's subprocess needs pytest-cov, which the
  publish workflow's bare-pytest env lacks — the test now skips there via
  `pytest.importorskip`, and publish.yml went green; (3) the test job now
  installs the same extras set as the canonical local coverage run
  (`[dev,api,database,email]`) so the published badge reports the
  documented 84% instead of the lean-install figure.


*(append one line per completed session — date, what, version if released)*
- **2026-12-20** — test & quality round (2/3): suite green on first run
  (640 passed + 4 justified PQC skips); security audit of the last five
  commits clean (the new `doctor` module has no subprocess calls and never
  touches key material, CI workflows intact, `bandit -r zyracrypt` clean)
  and `pip-audit` on the real dependency tree (verified in a clean-venv
  install of the built wheel) found **no known vulnerabilities**;
  real-user acceptance passed (clean venv: import, SimpleCrypt text+file
  round trips, wrong-password rejection, the full CLI incl.
  `doctor --json`, and all five `examples/` scripts). **Security fix**:
  `GroupE2EEncryption.export_group_key_for_member()` ignored the member
  public key and shipped the AES wrap key in plaintext (`temp_key`) — the
  group key is now genuinely wrapped (ECIES for EC keys, RSA-OAEP envelope
  for RSA keys, a `scheme` field, strict key validation and the new
  member-side `decrypt_exported_group_key()` helper; the insecure
  `temp_key` field is gone). **Coverage 76% → 86%** (group_e2e_api
  2% → 92%, group_e2e_encryption 32% → 95%, steganography 12% → 97%,
  enhanced_kdf 46% → 97%, kms_provider 33% → 82%) with 87 new tests
  incl. the PAKE registration/auth happy and failure paths. Suite:
  **727 passed + 4 skipped**. No PyPI release in this round (3/3 owns
  releases — the version stays 2.8.3 until then).
- **2026-12-20** — development round (1/3): **Type hints completion; `mypy`
  clean run in CI** (the last open Week-4 item) — `mypy zyracrypt` is clean
  over all 59 modules with the strictness flags (`warn_return_any`,
  `warn_unused_ignores`, `warn_redundant_casts`) in `pyproject.toml`; all
  186 pre-existing mypy errors fixed at the root (the biggest single win:
  typing the side-channel decorators + `SideChannelGuard.__call__` with
  `ParamSpec` so every `@timing_safe`-decorated function keeps its real
  signature instead of degrading to `Callable[..., Any]`); 100% of defs
  package-wide now have return annotations (AST-guarded by
  `tests/test_typing.py`); KDF derive paths fail fast on incomplete
  `KDFParameters`; new CI `mypy` job (installs the package with real
  dependencies first); 8 new tests (wiring contract, no-unannotated-defs
  invariant, beginner-API annotations, gate-rejects-bad-code failure
  paths). Also committed the work stranded by the interrupted 02:00
  release round (docs accuracy sweep, Arabic Sphinx landing page, Shamir
  exact-length fix, version 2.9.0 prep) after verifying it green — so
  tonight's 3/3 round can publish it. Suite: **722 passed + 7 justified
  skips**; ruff clean; black (CI scope) clean; docstring doctests 12
  passed. No PyPI release in this round (3/3 owns releases).
- **2026-12-21** — testing & quality round (2/3): **Full test surface
  restored; coverage 86% → 90%**. The round opened by repairing a drifted
  local environment (missing `pynacl`; `cryptography` 44.0.3 below the
  pinned `>=50.0.0` floor; stale `pillow`; and the hidden one — absent
  `[api]`/dev extras whose `importorskip` guards had silently dropped
  ~110 tests, including the whole 2026-12-20 coverage group, from every
  local run; suite went 617 → 739 green once restored). With the complete
  suite active: `threshold_multisig` 50% → **97%** (the full
  `MultisigManager` 2-of-3 flow — persistence across manager instances,
  required-signer policy, timeout expiry, tamper/double-sign/unknown-id
  rejection — plus Shamir split/reconstruct over any threshold subset with
  duplicate-x and threshold>total failure paths, Ed25519/ECDSA signer
  happy + failure paths, and dataclass serialization round trips),
  `enhanced_key_manager` 70% → **99%** (create/get/rotate/revoke/expiry/
  cleanup lifecycle, wrong-master-password `InvalidTag`, statistics and
  purpose filtering, HKDF derivation), `pqc_cryptography` 29% → 38%
  (every failure path reachable without liboqs),
  `envelope_encryption_kms` 73% → 79% (DEK wrap/unwrap, rotation, AES-GCM
  and ChaCha20-Poly1305 round trips, tamper detection, export/import —
  the remainder is AWS-KMS-only). Two real defects fixed: (1)
  `key_management.key_manager` lacked `from __future__ import
  annotations`, so the FFDH return annotations were evaluated at import
  time and leaked an upstream `CryptographyDeprecationWarning` on
  `cryptography` >= 51 with every `import zyracrypt`; (2) that regression
  had sailed through the import-hygiene test because CPython silently
  ignores the `-W error::...` command-line option at startup — the test
  now installs a working in-process filter and covers `key_manager`, so
  the guarantee is real again. Also hardened `get_available_kem_algorithms()`
  / `get_available_signature_algorithms()` to raise the module's clean
  `ImportError` instead of a bare `AttributeError` when liboqs is absent.
  Security review of the last five commits (group-key wrap ECIES/OAEP,
  `doctor`, typing round): adversarial look passed — strict EC/RSA key
  validation, purpose-bound HKDF info, fresh ephemeral keys, no plaintext
  secret fields, and `doctor` collects no environment variables.
  `pip-audit` on the package's declared dependency floors: **no known
  vulnerabilities**. Real-user acceptance from the built wheel in a clean
  venv: import, `SimpleCrypt` text + 512 KiB file round trips,
  wrong-password rejection, full CLI incl. `doctor` self-tests, and all
  five `examples/` scripts. New `tests/test_coverage_round_2026_12_21.py`
  pins 69 behaviors (happy + failure paths each). Suite: **808 passed +
  6 justified skips**; ruff, black (CI scope), mypy (59 modules) clean.
  No PyPI release in this round (3/3 owns releases).
- **2026-12-21** — **v2.9.0 released** (docs & release round, 3/3): PyPI
  now serves 2.9.0 (tag `v2.9.0` + GitHub Release; `publish.yml` verified).
  The release ships the three post-2.8.3 rounds that had deferred
  publishing: the `zyracrypt doctor` CLI + group-key export security fix
  (bump prepared 2026-12-20), the typing completion (mypy clean over all
  59 modules + CI gate), and the quality round (coverage 86% -> 90%,
  FFDH import-time warning leak fix). Docs-accuracy re-sweep for this
  round: **all 297 Python code blocks and all 8 `zyracrypt` CLI blocks in
  README.md, README_AR.md and docs/00-18 execute against the installed
  package** (3 justified skips: two long-running server demos, one
  liboqs-gated). The sweep — covering `docs/12-troubleshooting.md` and
  `docs/18-comprehensive-code-analysis.md` against the real API for the
  first time — fixed **47 broken or drifted example blocks across 10
  files** (docs/01, 02, 03, 04, 11, 12, 14, 17 EN+AR, 18): invented method
  names replaced with the real ones (`generate_rsa_keypair` ->
  `generate_rsa_key_pair` + `encrypt_rsa_oaep`,
  `compute_ecdh_shared_secret` -> `derive_shared_secret_ecdh`,
  `create_deniable_container` -> `create_hidden_layer` /
  `reveal_hidden_layer`, `KMSProvider.create` -> `LocalDevKMSProvider`,
  `KeyManager.create_key` -> `generate_and_store_symmetric_key`,
  `SecurityProfile.MODERATE` -> `SENSITIVE`, `share_index` -> `share_id`),
  non-ASCII bytes literals -> `.encode("utf-8")`, missing imports added
  (`SimpleCrypt`, `os`), continuation snippets made self-contained, an
  AEAD example that dropped `associated_data` on decrypt (guaranteed
  `InvalidTag`), a Shamir example exceeding the 32-byte field, and the
  envelope-rotation example corrected (rotation issues a NEW data key;
  old ciphertext stays readable via the old wrapped key). A type-hints
  note added to the API-reference intro. Re-verified after the edits:
  pytest green, ruff / black (CI scope) / mypy clean.
- **2026-12-21** — development round (1/3): **Packaging extras review; trim
  heavy dependencies — `pillow` is optional now** (the last unchecked
  ROADMAP item). Motivation: LSB steganography (`SteganographyUnit`) is the
  only feature importing PIL, yet every `pip install zyracrypt` paid for it.
  Changes: pillow moved from core `dependencies` to a new `stego` extra
  (also listed in `all`); `steganography_unit.py` loads PIL lazily via
  `_load_image_module()` so the module and its subpackage import
  pillow-free and the public methods raise a helpful `ImportError` carrying
  the exact install command; `zyracrypt doctor` reports pillow as the
  `stego` optional extra (row removed from the hard-deps table, absence
  silent — matching api/database/email); `requirements.txt` mirrors the
  core and gained the missing `defusedxml` floor; `ci.yml` installs `stego`
  for the test job and the clean-install smoke test now proves the
  subpackage imports + instantiates without pillow and that calling
  `embed_data` yields the guidance error. Docs: both READMEs (extras block
  + requirements line), docs/01 dependency table rebuilt (real floors + new
  extras table), docs/10 + docs/12 stego notes, docs/14 deployment sample,
  docs/16 EN+AR doctor sample regenerated from a real run, docs/18 comment.
  Tests: new `tests/test_stego_extra.py` — 14 tests, both paths (the three
  ImportError surfaces, chained `__cause__`, a fresh-interpreter
  PIL-blocked import, and pyproject/requirements/doctor/CI wiring
  contracts) plus doctor & hardening tests updated to the new contract.
  Suite: **822 passed + 6 skipped**; ruff, black (CI scope), mypy (59
  modules) clean. No PyPI release in this round (3/3 owns releases).

- **2026-12-22** — testing & quality round (2/3): **Clean-environment
  verification, dependency audit, real-user acceptance, and a coverage push
  (90% → 94%) with two real bug fixes in `secure_mpc_enclaves`.** The sandbox
  had been recycled between rounds, so the round started by rebuilding the
  canonical environment (`pip install -e ".[dev,api,database,email,stego]"`)
  — reproducing the previous round's lesson that stale/missing extras
  silently shrink the collected suite. Full suite from a clean coverage
  state: green, and the dependency tree audited with pip-audit (core
  requirements and the full extras set resolved against the OSV/PyPI DB):
  **no known vulnerabilities**. The sandbox-global hits (urllib3, vtk,
  weasyprint) belong to the base image, not to ZyraCrypt's tree. Adversarial
  review of `git log -5`: the stego lazy-import path keeps its capacity /
  delimiter validation, and the `from __future__ import annotations` FFDH
  fix is correct. Real-user acceptance from the built wheel in a clean venv:
  import, SimpleCrypt text / 1 MB bytes / file round trips, wrong-password
  rejection, fresh nonce per message, the full CLI (encrypt / decrypt /
  encrypt-text / decrypt-text / doctor), and all five `examples/` scripts
  (quickstart, file_encryption, key_management_demo, fernet_interop,
  cli_demo.sh) — all green. Coverage round
  `tests/test_coverage_round_2026_12_22.py` (109 tests, happy + failure
  paths each): `secure_mpc_enclaves` 65% → 99%,
  `secure_multi_party_computation` 75% → 98%, `threshold_multisig_enhanced`
  79% → 97%, `enhanced_kdf_password` 81% → 94%, `envelope_encryption_kms`
  79% → 87%; package total **90% → 94%**. The failure paths flushed out two
  genuine bugs, both fixed: (1) `MPCCoordinator.create_computation`
  json-serialises the function spec without a bytes handler, so any
  threshold-signature spec (whose `message` is documented as `bytes`) raised
  `TypeError: not JSON serializable`; the id hash is now bytes-aware. (2)
  `SecureKeyGeneration.secure_signing` retrieved shares from its own never-
  written enclave instead of the coordinator's enclave where
  `submit_secret_share` stores them, so signing silently always returned
  `None`; it now reads the coordinator's enclave and the happy path yields a
  real 32-byte signature. Also documented by tests: metadata tampering after
  envelope wrapping is caught by the integrity check, and HKDF-derived
  material is not password-verifiable by design. Suite: **937 tests, 0
  failures** (828 prior + 109 new; 6 justified skips); ruff clean, black
  clean (CI scope + touched files), mypy clean on the modified module. No
  version bump and no PyPI release in this round (3/3 owns releases).

- **2026-12-22** — جولة الاختبار والجودة (2/3): **تحقق من بيئة نظيفة، وتدقيق
  تبعيات، واختبار مستخدم حقيقي، ورفع التغطية من 90% إلى 94% مع إصلاح خطأين
  حقيقيين في `secure_mpc_enclaves`.** أُعيد بناء البيئة القياسية بعد إعادة
  تدوير الصندوق ثم نجحت المجموعة كاملة. تدقيق pip-audit لشجرة التبعيات
  (الأساسية وكل extras): لا ثغرات معروفة. المراجعة الأمنية العدائية لآخر
  خمسة التزامات سليمة. الاختبار الحقيقي من الحزمة المبنية في venv نظيفة:
  استيراد، roundtrip نصي و1MB وملف، رفض كلمة مرور خاطئة، nonce جديد لكل
  رسالة، CLI كامل، وخمسة سكربتات أمثلة — كلها ناجحة. ملف اختبار جديد بـ109
  اختبارًا (مسارا نجاح وفشل لكل تدفق): secure_mpc_enclaves 65%→99%،
  secure_multi_party_computation 75%→98%، threshold_multisig_enhanced
  79%→97%، enhanced_kdf_password 81%→94%، envelope_encryption_kms 79%→87%
  بإجمالي 90%→94%. كشف مسار الفشل خطأين حقيقيين وأُصلحا: (1) `json.dumps`
  في `create_computation` لا يتعامل مع bytes فكان يفشل أي مواصفة توقيع
  عتبية برسالة bytes؛ أصبح الاشتقاق متوافقًا مع bytes. (2) `secure_signing`
  كان يقرأ المشاركات من enclave خطأ لم يُكتب قطب فتعطّل التوقيع دائمًا؛
  يقرأ الآن enclave المنسق ويعيد توقيعًا حقيقيًا بطول 32 بايت. كما وثّقت
  الاختبارات أن العبث بالبيانات الوصفية بعد التغليف يُكتشف بفحص السلامة.
  المجموعة: **937 اختبارًا، صفر إخفاقات** (6 تخطيات مبررة)؛ ruff وblack
  وmypy نظيفة. لا bump للإصدار ولا نشر PyPI في هذه الجولة (3/3 يتولى النشر).

- **2026-12-22** — docs & release round (3/3): **v2.10.0 released to PyPI +
  MPC documentation brought to full, verified depth.** Release leg (AGENTS.md
  steps 10-15): version bumped 2.9.0 → **2.10.0** (minor — the pillow/stego
  packaging feature) in both `pyproject.toml` and `zyracrypt/__init__.py`;
  the `[Unreleased]` CHANGELOG section (pillow-as-extra change + the two
  MPC fixes from the 2/3 round) retitled `[2.10.0] — 2026-12-22` with a new
  Testing bullet (109-test coverage round, 90% → 94%); full suite re-run
  after the bump: **931 passed + 6 skipped**; sdist + wheel built and
  smoke-tested in a fresh venv before upload (import + version, text and
  file `SimpleCrypt` round trips via the real `decrypt_file` → `Path`
  contract, `zyracrypt --version` CLI, and the pillow-free stego lazy guard
  raising the documented `ImportError` with the `[stego]` install hint and
  chained `ModuleNotFoundError` cause). Uploaded with twine
  (`TWINE_USERNAME=__token__`), verified on
  `pypi.org/pypi/zyracrypt/json` (**2.10.0, 2 files**), committed
  (`6d0134b`), tagged `v2.10.0`, pushed, and the GitHub Release created via
  the API (**id 491643188**) with CHANGELOG-derived notes; `publish.yml`
  triggered by the release and `ci.yml` by the push (Security workflow green
  first). Docs leg: docs/07 API reference completed for the MPC module — new
  `MPCCoordinator` and `SecureKeyGeneration` sections (register / bytes-aware
  `create_computation` / `submit_secret_share` / execute / status;
  `distributed_key_generation` / `get_key_info` / `secure_signing` including
  the index-1-share requirement and the soft `None` failure) with every new
  example executed against the installed package; fixed the stale
  `EnclaveType` constant list (`HARDWARE_ENCLAVE` → real `SECURE_MEMORY` +
  `HSM_ENCLAVE`); docs/04 gained a verified "Secure Signing" subsection with
  a real 32-byte-signature example and the 2.10.0 regression note; docs/13
  FAQ now documents the `stego` extra requirement beside its example (the
  one stego page the previous sweep missed). Re-verified: the three docs/04
  MPC examples and the docs/18 MPC block run green against the fixed
  package; Sphinx still builds warning-free under `sphinx -W`. No PyPI
  re-publish after the docs commits (docs are not worth a release; 2.10.0
  remains the latest).

- **2026-12-22** — جولة التوثيق والنشر (3/3): **نشر 2.10.0 على PyPI + إتمام
  توثيق MPC بعمق مُتحقَّق منه.** ساق النشر (خطوات 10-15): رُفع الإصدار
  2.9.0 → **2.10.0** (minor لميزة pillow/stego) في الملفين معًا؛ أُعيد
  تسمية قسم CHANGELOG غير المُصدر إلى `[2.10.0]` مع بند تغطية جديد؛
  المجموعة كاملة بعد الرفع: **931 ناجحًا + 6 تخطّيات**؛ بُنيت sdist وwheel
  واختبرت في venv نظيفة قبل الرفع (استيراد، roundtrip نصي وملفي، CLI،
  وحرس stego الكسول برسالة التلميح الصحيحة)؛ رُفعت بـ twine وتحقق PyPI
  (**2.10.0، ملفان**)؛ commit `6d0134b` وتاغ `v2.10.0` وGitHub Release
  (**id 491643188**) بملاحظات من CHANGELOG، وشغّل publish.yml تلقائيًا.
  ساق التوثيق: أكمل docs/07 مرجع MPC بقسمَي `MPCCoordinator` و
  `SecureKeyGeneration` مع تنفيذ كل مثال فعليًا ومطابقة مخرجاته؛ أصحح قائمة
  `EnclaveType` القديمة (`HARDWARE_ENCLAVE` → `SECURE_MEMORY` +
  `HSM_ENCLAVE`)؛ أضاف docs/04 قسم "التوقيع الآمن الموزع" بمثال توقيع
  32 بايت حقيقي وملاحظة إصلاح 2.10.0؛ ووثّق docs/13 متطلب extra
  `stego` بجوار مثاله. أُعيد التحقق: أمثلة MPC الثلاثة في docs/04 وكتلة
  docs/18 تعمل بنجاح على الحزمة المُصلحة، وSphinx يُبنى بلا تحذيرات تحت
  `sphinx -W`. لا إعادة نشر بعد commits التوثيق (التوثيق لا يستحق إصدارًا؛
  2.10.0 تبقى الأحدث).

- **2026-12-22** — development round (1/3): **Commitment-verified threshold
  signing — `secure_signing` now works for the full participant set.**
  All 26 ROADMAP checkboxes and the issue tracker were empty, so the round
  picked the closest remaining defect to the maintenance arc: the
  documented demo limitation left behind by the 2.10.0 MPC fixes. Two real
  problems fixed in `advanced_features.secure_mpc_enclaves`: (1) shares
  were transferred by index 1 only, so any multi-participant signing list
  never reached `PARTICIPANTS_JOINING` and returned `None` — signing
  worked only for `[first_participant]`; (2) the signature hashed whatever
  shares were transferred without proving they reconstruct the generated
  key, so an accidental partial set could yield an unverified digest.
  Fix: `distributed_key_generation` records a SHA-256 key commitment in the
  coordinator's enclave (raw key never stored — it lives solely in the
  XOR-split shares); `secure_signing` transfers each listed participant's
  actual share (any index), reconstructs via XOR and signs only on a
  commitment match. Full participant list ⇒ 32-byte signature (deterministic
  per key+message, message-bound); partial subsets / tampered shares /
  missing commitment ⇒ soft `None`; direct manual `threshold_signature`
  computations without a source id keep the historical behaviour (pinned by
  the untouched `test_threshold_signature_end_to_end`). 12 new tests in
  `tests/test_secure_signing_round.py` (happy + failure paths each) and the
  multi-participant case in the coverage round updated to the new contract;
  adversarial checks: share tampering detected, empty lists, wrong
  participants, fail-closed executor. Full suite **943 passed + 6 skipped**
  (949 items); ruff clean, black clean (CI scope + touched files), mypy
  clean over all 59 modules. Docs: docs/04 secure-signing section rewritten
  to the verified contract (example re-executed, output matches comments),
  docs/07 `secure_signing` entry updated with the full history, CHANGELOG
  [Unreleased] entry. No version bump and no PyPI release in this round
  (3/3 owns releases).

- **2026-12-22** — جولة التطوير (1/3): **توقيع عتبي مُتحقَّق بالالتزام —
  `secure_signing` يعمل الآن مع كامل مجموعة المشاركين.** كانت كل بنود
  ROADMAP الـ26 مؤشرة والقضايا فارغة، فاختارت الجولة أقرب عيب متبقٍ لقوس
  الصيانة: القيد التجريبي الموثّق الذي تركته إصلاحات 2.10.0. أُصلح عطلان
  حقيقيان في `secure_mpc_enclaves`: (1) كانت المشاركات تنقل بفهرس 1 فقط
  فلا تصل أي قائمة توقيع متعددة الأطراف إلى حالة الجاهزية وتعيد `None` —
  كان التوقيع يعمل مع `[أول مشارك]` فقط؛ (2) كان التوقيع يجزّئ أي مشاركات
  نُقلت دون إثبات أنها تعيد بناء المفتاح، فكانت مجموعة جزئية قد تنتج
  مضموعًا غير مُتحقَّق منه. الإصلاح: `distributed_key_generation` يسجل
  التزام sha256 للمفتاح في enclave المنسق (المفتاح الخام لا يُخزن أبدًا —
  يعيش في المشاركات المقسومة فقط)؛ `secure_signing` ينقل مشاركة كل مشارك
  مُدرج الفعلية (أي فهرس) ويعيد البناء عبر XOR ولا يوقّع إلا عند تطابق
  الالتزام. القائمة الكاملة ⇒ توقيع 32 بايت (حتمي لكل مفتاح+رسالة
  ومرتبط بالرسالة)؛ المجموعات الجزئية أو المشاركات العبثت أو التزام مفقود
  ⇒ `None` هادئ؛ الحسابات اليدوية المباشرة بلا معرّف مصدر تحتفظ بالسلوك
  التاريخي (ثبّته `test_threshold_signature_end_to_end` غير المعدّل).
  12 اختبارًا جديدًا في `tests/test_secure_signing_round.py` (مسارا نجاح
  وفشل لكل سلوك) وتحديث حالة الأطراف المتعددة في ملف جولة التغطية للعقد
  الجديد؛ فحوص عدائية: كشف عبث المشاركات، قوائم فارغة، أطراف خاطئة، منفّذ
  يفشل مغلقًا. المجموعة الكاملة **943 ناجحًا + 6 تخطّيات** (949 عنصرًا)؛
  ruff وblack (نطاق CI + الملفات الملموسة) وmypy على 59 وحدة نظيفة.
  التوثيق: قسم التوقيع الآمن في docs/04 أعيد كتابته للعقد المُتحقَّق
  (المثال نُفّذ وطابقت مخرجاته التعليقات)، مدخل `secure_signing` في
  docs/07 حُدّث بالتاريخ الكامل، ومدخل CHANGELOG [Unreleased]. لا bump
  ولا نشر PyPI في هذه الجولة (3/3 يتولى النشر).

- **2026-12-23** — جولة الاختبار والجودة (2/3): **76 اختبارًا جديدًا، تغطية
  94% → 95%، وإصلاح حقيقي كشفته الاختبارات.** البيئة أُعيد بناؤها على مجموعة
  extras المرجعية لـ CI (`dev,api,database,email,stego`) بعد تدوير الصندوق،
  فطابقت المجموعة CI حرفيًا (943 ناجحًا + 6 تخطّيات قبل الجولة). **الاختبار
  كمستخدم حقيقي:** بُنيت العجلة 2.10.0 (`python -m build`) وثُبّتت في venv
  نظيفة، ثم اجتازت: استيراد `zyracrypt`، دورة SimpleCrypt النصية (حمولة
  عربية/يونيكود) والملفية عبر `encrypt_file`/`decrypt_file`، رفض كلمة مرور
  خاطئة (`WrongPasswordError`)، رفض نص مشوّه (`CorruptedDataError`)، أمر
  `zyracrypt` CLI كاملًا (`--version`/`info`/تشفير وفك ملف)، وسكربتات
  examples/ الخمسة كلها (`quickstart.py`، `file_encryption.py`،
  `key_management_demo.py`، `fernet_interop.py`، `cli_demo.sh`). **الفحص
  الأمني:** `git log -5` أُعيد قراءته بنظرة عدائية على مسار التوقيع
  المُتحقَّق بالالتزام (fail-closed مؤكد: التزام مفقود أو مشاركات ناقصة أو
  مغشاة ⇒ `None`، ولا مفتاح خام خارج مجموعة المشاركات)؛ `pip-audit` عُصُر
  على شجرة تبعيات ZyraCrypt الفعلية (24 حزمة) فأظهر: dnspython 2.8.0
  (انتقالي عبر email-validator) فيه CVE-2026-114605/CVE-2026-128089 — لا
  يثبّته المشروع فالتثبيتات الجديدة تحسم على 2.9.x المصلَّحة (رُفع محليًا)؛
  pillow 13.0.0 فيه CVE-2026-137940 (DoS في ImageMath، لا إصلاح علوي بعد)
  **غير قابل للوصول** عبر ZyraCrypt — لا استخدام لـ ImageMath ولا عمليات
  حسابية على صور mode-I (تحقق grep)؛ موثّق في CHANGELOG للجولة القادمة.
  **الإصلاح:** اختبارات التغطية كشفت أن `EnvelopeKeyManager._ensure_master_kek`
  يولّد مفتاح KEK رئيسيًا جديدًا في كل استدعاء (البحث يتطلب وصف
  "Master KEK" في wrapped_keys حيث لا يُسجَّل المفتاح أبدًا، والوصف
  المولّد مختلف) — صُحح بتخزين معرف KEK على مستوى الكائن مع إعادة تحقق من
  مخزن المزود. **الاختبارات الجديدة** (`tests/test_coverage_round_2026_12_23.py`,
  76 اختبارًا بمسارا نجاح وفشل): kms_provider 82%→**95%**،
  envelope_encryption_kms 87%→**96%** (مسارات AWS-KMS عبر عميل وهمي)،
  side_channel_protection 82%→**100%** (دورة عمياء RSA بمفتاح حقيقي)،
  homomorphic_encryption 86%→**97%**، مع حرسا core_cryptography الدفاعيان
  الأخيران (بث بلا مفتاح ولا كلمة مرور، وتوصية متماثلة غير معالجة) —
  الوحدة أصبحت 100% فعليًا. المجموعة الكاملة **1019 ناجحًا + 6
  تخطّيات** (1025 عنصرًا)؛ ruff (نطاق CI) وblack وmypy على 59 وحدة نظيفة.
  لا bump ولا نشر PyPI في هذه الجولة (3/3 يتولى النشر).
- **2026-12-23 (release round 3/3)** — v2.10.1 released: patch release
  folding in the post-2.10.0 work (commitment-verified `secure_signing`
  for the full participant set, stable master KEK in
  `EnvelopeKeyManager`, pip-audit findings assessed, 76 new coverage
  tests). Version bumped in `pyproject.toml` +
  `zyracrypt/__init__.py` together, CHANGELOG `[Unreleased]` →
  `[2.10.1]`; suite **1019 passed + 6 skipped**, ruff/black clean;
  sdist + wheel built with `python -m build`. **Publishing note:** the
  direct `twine upload` was blocked this round — `upload.pypi.org`
  became unreachable from the maintenance sandbox (TCP connect timeout
  on every attempt while `pypi.org` itself responded fine), so the
  release went through the documented idempotent fallback instead:
  pushed `main` + tag `v2.10.1`, created GitHub Release
  (`id 493328395`) via the API, and the `Publish to PyPI` workflow ran
  the full suite, built, uploaded and verified 2.10.1 on PyPI from
  GitHub's runners — **PyPI shows 2.10.1, CI and Security workflows
  green** on the pushed commit. Post-release verification from a clean
  venv against the published wheel: `import zyracrypt`, SimpleCrypt
  text roundtrip (Arabic payload), file roundtrip via
  `encrypt_file`/`decrypt_file`, stable master KEK, and
  `zyracrypt --version` → `zyracrypt 2.10.1` — all green. **Docs
  depth:** `EnvelopeKeyManager` (the class fixed in this release) was
  undocumented — docs/03 gained a full KEK→DEK hierarchy guide section
  with a self-contained example executed verbatim, and docs/07 gained a
  complete API-reference section (all eight public members,
  signatures/returns/exceptions cross-checked against the source,
  catching that DEK ids start with `dek-` while KMS-side keys use
  `dev-key-`); README's SimpleCrypt file example is now self-contained
  and a stateful sweep re-ran all five README examples against the
  installed 2.10.1 — 5/5 green. Progress logged here; no ROADMAP open
  items remain.
- **2026-12-23 (development round 1/3)** — No open ROADMAP items or issues
  remained, so the round completed the master-KEK stability work where the
  2026-12-23 quality round had stopped: `EnvelopeKeyManager` reuse now
  extends **across manager instances**. A fresh instance over the same
  provider/storage still minted a new KEK (the legacy `wrapped_keys`
  lookup can never match a generated key), so `_ensure_master_kek` gained
  a provider-store reuse step: reuse a `role: master_kek` key from the
  provider's own store when it exposes one — preferring the KEK the stored
  DEKs reference (correct pick after a master-KEK rotation), then the
  oldest by creation time — minting only when nothing reusable exists
  (storeless providers keep the old behaviour). 11 new tests in
  `tests/test_kek_reuse_round.py` (happy: cross-instance reuse, DEK
  preference, store-reload stability, DEK round trips incl. AES-128 and
  ChaCha20 under the shared KEK; failure: legacy-entry precedence,
  stale-cached-KEK fallback, storeless boundary). Suite **1030 passed +
  6 skipped** (1025 baseline + 11 new); ruff, black, mypy clean. Docs
  updated where the reuse boundary was described (docs/03 guide note,
  docs/07 API-reference note) + CHANGELOG Unreleased. Sandbox note: the
  environment had been recycled — runtime deps (pynacl) and the
  `[api]`/`[stego]` extras had to be reinstalled before the suite could
  collect; future rounds should run `pip install -e ".[api,stego,dev]"`
  first if imports fail. No version bump (3/3 handles releases).
- **2026-12-24 (docs & release round 3/3)** — Released **2.10.2** with the
  cross-instance master-KEK reuse fix from the 2026-12-23 development round:
  version bumped 2.10.1 → 2.10.2 in `pyproject.toml` +
  `zyracrypt/__init__.py`, CHANGELOG `Unreleased` → `[2.10.2] — 2026-12-24`,
  full suite re-run green before the push (**1030 passed + 6 skipped**).
  Build: `python -m build` produced wheel + sdist, `twine check` PASSED on
  both. Direct `twine upload` from the sandbox **still blocked**
  (upload.pypi.org TCP timeout — connection killed mid-upload after 170 s,
  exit 124; same network posture as the 2.10.1 round), so the documented
  fallback ran again: push `main` (commit `d6eb0e5`) + tag `v2.10.2` +
  GitHub Release id 495023112 → `publish.yml` (release-triggered,
  idempotent) built and uploaded from GitHub infrastructure and completed
  **success**; CI and Security (pip-audit + bandit) green on the pushed
  commit. PyPI verification: JSON `info.version` = 2.10.2 (wheel 172,131 B
  + sdist, requires_python >=3.10), simple index listing present. Real-user
  smoke test in a clean `python -m venv` installed `zyracrypt==2.10.2` from
  PyPI: import + `__version__`, SimpleCrypt text roundtrip
  (`encrypt_text`/`decrypt_text`), file roundtrip (`report.pdf` →
  `report.pdf.zc` → decrypt writes back), and CLI `--version` ("zyracrypt
  2.10.2") — all green. Docs accuracy re-verified against the installed
  2.10.2: docs/03 EnvelopeKeyManager example block executed verbatim in a
  temp cwd (green), README stateful sweep 5/5 blocks pass, docs/07
  EnvelopeKeyManager note matches the implemented cross-instance reuse.
  pip tip learned this round: pip's HTTP cache can serve a stale
  pypi.org/simple page after a release — use `pip install --no-cache-dir`
  (or wait for cache expiry) when a fresh version "isn't found" moments
  after upload; the JSON API had already shown the new version.
- **2026-12-24 (development round 1/3)** — No open ROADMAP items or
  mergeable contribution remained (the three open PRs from August 2026
  predate the 2.1.0 restructure and still target the removed top-level
  layout — left for the owner), so the round closed a real user-facing
  gap: **`--password-stdin` for the CLI password commands** (`encrypt`,
  `decrypt`, `encrypt-text`, `decrypt-text`). Until now scripts and CI
  had only two bad options: `-p` (password leaks into shell history and
  the `ps` process list) or the hidden `getpass` prompt (needs a TTY).
  The new flag reads the password from the first stdin line — SSH/Docker
  style — stripping one trailing `\n`/`\r\n` and ignoring the rest;
  `-p` + `--password-stdin` is a usage error (exit 2), as are a closed
  stdin and an empty first line, while wrong passwords stay operational
  errors (exit 1) so automation can distinguish "fix my invocation" from
  "wrong secret". 13 new tests in `tests/test_cli_password_stdin.py`
  (happy: newline/EOF/CRLF-terminated input, first-line-only, unicode
  passwords, text and file round trips, real subprocess pipes; failure:
  mutual exclusion, closed stdin, empty line, wrong password) + four new
  `cli.py` doctests (stdin round trip, mutual exclusion, empty stdin).
  Suite **1043 passed + 6 skipped** (1030 baseline + 13 new); ruff,
  black and mypy clean. Docs: docs/16 EN+AR gained a "Password input
  modes" section (why `-p` leaks and the three safe alternatives),
  docs/07 CLI section mentions the flag, both READMEs show the pipe
  pattern, CHANGELOG Unreleased. No version bump (3/3 handles
  releases).
- **2026-12-25 (testing & quality round 2/3)** — Full-suite regression
  green (**1055 passed + 6 skipped**, 1043 baseline + 12 new), ruff and
  mypy clean, CI-gated black files clean. Security review of the last
  five commits found no issues in the new `--password-stdin` handling
  (first-line-only read, CR/LF strip, mutual exclusion with `-p`, no
  password logging) or the cross-instance master-KEK reuse fix.
  pip-audit run on an exact-surface clean venv install of
  `zyracrypt[api,stego]` 2.10.2 (wheel built this round): one advisory —
  **pillow CVE-2026-137940 / GHSA-rr9w-vmjp-9cg9** (ImageMath
  divide/modulo trap on `INT32_MIN / -1`, affects ≤ 13.0.0, no fixed
  release published yet). Verified **not exploitable via ZyraCrypt**:
  `SteganographyUnit` never touches `ImageMath` (open/convert/load/save
  only). Stego floor bump is a watch item — raise
  `pillow>=13.0.1`-equivalent as soon as upstream ships the fix. The
  tornado/urllib3/vtk/weasyprint findings in the maintenance sandbox
  belong to sandbox tooling, not the package's dependency surface.
  Real-user smoke test of the wheel in a clean venv: 12/12 PASS
  (import+version, SimpleCrypt text/bytes/file round trips incl.
  WrongPasswordError, CLI module + console script, `--password-stdin`
  pipe flow, mutual-exclusion exit 2, and all four `examples/*.py` plus
  `cli_demo.sh`). Coverage work targeted the largest gap,
  `advanced_features/hybrid_pqc_enhanced.py` (79% → **97%**; core
  cryptography modules were already at 100%): 12 new tests in
  `tests/test_hybrid_pqc_fallbacks_2026_12_25.py` pinning the degraded
  modes — constructor RuntimeErrors (no PQ library / failed handle init),
  pre-1.0 adapter spellings via stub modules, the quantcrypt branch via
  a stub `MlKem768`/`Kyber1024` handle (full key-exchange round trip +
  placeholder signing), the no-scheme placeholder signer, the no-library
  simulation (classical ECDH real, PQ half random by design) and the
  unknown-curve secp256r1 defaults. The round found and fixed a real
  bug: the fallback signature keypair minted two *independent* random
  blobs while placeholder sign/verify derive from `private[:32]` /
  `public[:32]`, so degraded-mode signatures could never verify their
  own contract — the public blob now starts with exactly the private
  one (real ML-DSA paths untouched). CHANGELOG Unreleased gained Fixed
  + Security entries. Remaining known-uncoverable lines (8) are
  environment-bound: quantcrypt import success, pre-1.0 pqcrypto probe,
  dilithium5 alias, and one dead `keygen()` branch behind an always-true
  `hasattr` (noted for the next dev round; safe to remove). No PyPI
  upload (3/3 owns releases).
- **2026-12-25 (docs & release round 3/3)** — Released **2.11.0**
  (minor: the pending `--password-stdin` feature + the degraded-mode
  placeholder-signature fix from the earlier rounds) and, hours later,
  **2.11.1** (patch) after the docs sweep surfaced a real functional bug.
  Both releases built with twine and uploaded **directly** this session —
  `upload.pypi.org` was reachable again after the TCP-blocked rounds of
  2026-12-23/24 (the tag + Release → publish.yml fallback stays the
  documented backup); GitHub Releases 496451829 (v2.11.0) and 496472780
  (v2.11.1) point at the tags, and publish.yml ran idempotently on top.
  **The docs sweep paid for itself:** re-running the docs/05 signing
  example against the installed package exposed that hybrid signatures
  could never verify at security levels 192/256 —
  `generate_hybrid_signature_keypair` hardcoded P-256 (64-byte blob)
  while `hybrid_verify` deserialises against the level's curve (P-384 /
  48-byte coords at 192, P-521 / 66 at 256). Fixed: the classical
  signature key now uses the level curve with matching coordinate
  sizes, and `algorithm_info['classical']` names the real curve. 10 new
  tests in `tests/test_hybrid_signature_levels_2026_12_25.py`. The new
  tests also caught a state leak: the constructor shared a *reference*
  to the `SECURITY_LEVELS` entry, so tuning one engine's curve rewired
  every engine from that level — each engine now gets a
  `dataclasses.replace` copy. Docs: docs/05 security-level table now
  reports the engine's actual ML-KEM configuration (the old
  Kyber512/768/1024 table never matched the code) plus a new
  degraded-mode section (RuntimeError ladder, quantcrypt fallback,
  `fallback` simulation semantics, degraded signature guarantees);
  docs/07 requirement note corrected from liboqs to pqcrypto/quantcrypt,
  signature level-curve contract + `hybrid_sign` return type fixed.
  Verified green this round: README block sweep 5/5 (now run in a
  scratch cwd — the README's `report.pdf` demo block used to litter the
  repo root; `.gitignore` gained the artifact patterns), docs/03 block
  verified, docs/16 password-input examples re-run literally (file
  round trips, mutual exclusion exit 2, closed stdin exit 2, empty line
  exit 2, wrong password exit 1). Suite **1066 passed + 6 skipped**
  (1043 + 12 fallback tests from the quality round + 11 new here);
  ruff, mypy, black gates clean. pillow CVE-2026-137940 watch item
  stands: upstream still ships 13.0.0 as the latest release, so the
  stego floor bump remains queued.
- **2026-12-25 (development round 1/3)** — Hybrid signing usability round on
  top of the 2.11.1 level-curve fix, three changes in one thematic commit.
  **Level-agnostic verification:** `hybrid_verify` deserialised the classical
  public key against the VERIFIER's configured curve, so a signature made at
  one security level could never verify under an engine configured at any
  other level; it now reads the curve the signature DECLARES
  (`algorithm_info['classical']`), with the engine curve kept as fallback for
  keypairs without `algorithm_info` and unknown names — fail-closed semantics
  unchanged, `public_keys` annotation corrected to `dict[str, Any]`.
  **Persistence:** the noted cross-process gap is closed — `hybrid_sign`
  needs the live `classical_obj`, which existed only in the generating
  process, so hybrid signing keys could not be saved at all. New
  `save_hybrid_signature_keypair`/`load_hybrid_signature_keypair` write and
  rebuild the full `(public_keys, private_keys)` pair (incl. the live EC
  object) from a passphrase-REQUIRED bundle: scrypt (n=2**14, r=8, p=1) →
  AES-256-GCM, fresh 16-byte salt + 12-byte nonce per save, mode 0600, both
  halves stored so sign/verify stay mutually consistent (degraded-mode
  placeholder pq keys preserved verbatim);
  WrongPasswordError/CorruptedDataError semantics match SimpleCrypt.
  **quantcrypt backend fix (found by adversarial API check against the real
  installed package):** the branch probed `MlKem768`/`Kyber1024` class names
  — real quantcrypt 1.0.x ships NIST names (`MLKEM_*`) — so it never engaged
  and engines silently degraded to the no-library simulation; the assumed
  call surface (`generate_keypair`/`encapsulate` → `(shared_secret,
  ciphertext)`) also mismatches the real `keygen`/`encaps` → `(ciphertext,
  shared_secret)` API, and no DSS was ever wired so signatures degraded to
  placeholders. New `_QuantcryptKemAdapter`/`_QuantcryptDssAdapter`
  normalize both release families (incl. legacy order and bool-returning
  verify) onto the uniform surface; the engine's per-library branches
  collapse; real ML-DSA-87 signs under quantcrypt; `quantcrypt>=1.0.0`
  (linux) joined the dev extra so CI guards the real backend (wheels cover
  cp310-313 / manylinux_2_39, ubuntu-latest verified). **Dead-path cleanup
  (the item the quality round queued):** the engine's `keygen()` fallback
  behind the always-true `hasattr` on the DSS adapter is gone, as are the
  redundant `hasattr` probes in `hybrid_sign`/`hybrid_verify`; spy tests pin
  the uniform adapter surface. 51 new tests (42 in
  `tests/test_hybrid_signature_persistence_2026_12_25.py` — persistence,
  level-agnostic verification, adapter contract; 9 in
  `tests/test_quantcrypt_backend_2026_12_25.py`); suite **1117 passed + 6
  skipped**; ruff, mypy and the black gate clean. Docs: docs/05 gained
  cross-level verification + persistence sections and docs/07 entries were
  updated/added (both docs/05 blocks executed verbatim against the installed
  package; docs/07 block run in a scratch cwd). CHANGELOG Unreleased queued
  (feature → minor at the next release round); no PyPI upload (3/3 owns
  releases). Stale external PRs #1-#3 triaged with a rebase request
  (pre-2.1 layout, conflicting with the single-package restructuring).
  **Watch item added this round:** quantcrypt pulls `orjson` transitively
  (dev-only; ZyraCrypt never imports it) and its latest release 3.13.0
  carries 8 unfixed advisories (PYSEC-2026-4403/4404/4405/4406 — JSON
  codec heap overflow + key-cache issues). Every orjson >= 3.5.0 is
  affected and quantcrypt requires >= 3.10.0, so no pin dodges them;
  ZyraCrypt exercises none of the affected surfaces (no orjson calls in
  the package). The Security workflow ignores exactly those four IDs with
  justification — remove them when upstream ships a fix.
- **2026-12-26 (testing & quality round 2/3)** — Full-suite regression green
  on the first run (**1117 passed + 6 skipped**; pre-round baseline after
  pulling the 2.11.1 + quantcrypt-backend work), ruff/mypy clean, CI-gated
  black files clean. Security re-audit of the last five commits (signing-key
  persistence bundle, quantcrypt adapters, security.yml orjson exemptions)
  with focus on input lengths, key management and sensitive-data flow:
  bundle parsing validates magic/version/minimum length before slicing,
  GCM auth failure maps to `WrongPasswordError`, EC reconstruction keeps
  `cryptography`'s point validation hostile-input-safe, sign/verify are
  fail-closed. **One concrete gap found and fixed:** `save_hybrid_signature_keypair`
  relied on `os.open`'s mode argument, which applies only on CREATE —
  re-saving over an existing wider-permission bundle (e.g. 0644 from an
  older tool) silently kept it wide while holding private key material.
  The save path now `os.fchmod`s to 0600 before writing (same pattern the
  integrity-protected audit log already used), with explicit fd-ownership
  handling so a failed `fdopen`/write never double-closes or masks the
  original error. pip-audit: maintenance-sandbox hits (gradio/jupyter/vtk/
  tornado families) confirmed as sandbox toolchain; the authoritative run
  is a pip-audit inside a clean venv holding only the built wheel's runtime
  face — **zero advisories** (cryptography 51.0.1, PyNaCl 1.6.2,
  argon2-cffi 25.1.0, defusedxml 0.7.1). Watch items re-checked upstream:
  pillow still tops out at 13.0.0 (CVE-2026-137940 unfixed) and orjson at
  3.13.0 (PYSEC-2026-4403/4404/4405/4406 unfixed) — existing justified
  ignores stay. Real-user smoke of the freshly built 2.11.1 wheel in a
  clean venv: **15/15 PASS** (import+version, SimpleCrypt text/file
  roundtrips incl. `WrongPasswordError`, CLI `encrypt`/`decrypt` file and
  `encrypt-text`/`decrypt-text`, all four `examples/*.py`). Coverage round
  targeted the lowest modules (core cryptography was already 100%):
  `advanced_features/pqc_cryptography.py` **38% → 99%** via a fake-`oqs`
  backend exercising every wrapper body (KEM/signature roundtrips,
  verify-exception collapse, algorithm listings) plus the hybrid
  encrypt/decrypt glue on REAL AES-GCM (full-length and <32-byte secret
  key derivation, IV/tag/ciphertext slicing, custom symmetric ciphers,
  tamper → `InvalidTag`), with a real-liboqs roundtrip auto-skip;
  `advanced_features/security_hardening.py` **90% → 100%** (lockout expiry
  clearing state, remaining-lockout query, failure-rate and
  unusual-duration anomalies, audit-log blank/malformed/missing-file
  verification, write-failure fd cleanup, swallowed handler exceptions,
  critical-IP blocking, `validate_input` error path);
  `post_quantum_cryptography` package init **56% → 100%** (ImportError
  branch via a `None`-shadowed submodule reload, `is_pqc_available` in
  both states) and its placeholder unit **89% → 100%** (`simulate_qkd`,
  dummy KEM surface). 32 new tests in
  `tests/test_quality_round_2026_12_26.py`; suite now **1149 passed +
  7 skipped**, TOTAL coverage **96% → 98%**. CHANGELOG Unreleased gained
  a Fixed bullet (bundle overwrite permissions) and a Security entry;
  docs/05 persistence section wording now states the 0600 guarantee holds
  on overwrite too. No PyPI upload (3/3 owns releases).

### 2026-12-26 — docs & release round (3/3): v2.12.0 published

Read AGENTS.md, pulled main (up to date at 2c103d6), full pytest green
(**1149 passed + 7 skipped**). Release review against PyPI (latest 2.11.1):
four unreleased commits worth a version — the hybrid signing-keypair
persistence feature, the real-quantcrypt-backend fix, the dead-path cleanup
and the 0600-on-overwrite tightening — so **2.12.0** (minor, feature rule)
was bumped in pyproject.toml + `__init__.py`, the Unreleased CHANGELOG
section was dated 2026-12-26, and `chore(release): v2.12.0` (4c3bd71) was
pushed. `python -m build` produced the sdist + wheel; **twine upload to
PyPI succeeded directly this time** (the earlier upload.pypi.org block did
not reproduce) and the PyPI JSON API confirmed `2.12.0` as the latest
version. Tag `v2.12.0` pushed; GitHub Release created via the API
(release id 497592335) with the full Added/Fixed/Security/Quality notes;
publish.yml ran on the release (idempotent skip as designed) and CI is
green on main. Docs accuracy work: every README and docs/05 example was
re-executed against the installed package — **9/9 PASS**, including the
persistence example's 0600-on-overwrite claim and its error semantics, and
all four examples/ scripts. Docs expansion (rule 5: docs are part of the
feature): new runnable example `examples/hybrid_signing_persistence.py`
(ruff + black clean), README/README_AR feature-matrix and examples-list
rows for hybrid signing-keypair persistence + level-agnostic verification,
docs/07 persistence entry now states the 0600 guarantee holds on overwrite
and links the example, docs/05 links it too. CHANGELOG Unreleased gained a
Docs entry. No new ROADMAP work items were opened (all 26 checked).

**Addendum — publish-gate repair (same round, ~30 min later).** The
release-event run of publish.yml on v2.12.0 FAILED at its "Run test suite
first" step while the direct twine upload had already succeeded — the
release itself was never at risk (PyPI showed 2.12.0 within a minute, and
the workflow's upload step is skipped for existing versions anyway). Root
causes, both pre-existing contract violations that the minimal publish
environment finally exposed: `tests/test_typing.py` skipped its mypy-gate
tests on `shutil.which("mypy")` yet invoked `python -m mypy`, and the
refreshed ubuntu-latest runner image now ships a mypy CLI on PATH — so the
guard stopped skipping and the module invocation failed inside the bare
venv; and the 2026-12-26 quality round's bundle-overwrite tests built real
`HybridPQCEngine` instances without a backend guard, raising RuntimeError
in an environment with no liboqs/pqcrypto/quantcrypt. Fixed in 7d0f199
(`test:`): the mypy guard now checks `importlib.util.find_spec("mypy")`
(matching the actual `python -m mypy` invocation) and the overwrite class
skips without a real PQC backend like its sibling PQC tests. Verified in a
reproduction venv mirroring publish.yml exactly: 947 passed + 29 skipped,
0 failures (was 7 FAILED); the full dev env is unchanged at 1149 passed +
7 skipped. publish.yml was re-triggered via `workflow_dispatch` on main to
leave a green publish run for the release; CHANGELOG Unreleased documents
the fix.

### 2026-12-26 06:00 — development round (1/3): hybrid signing reaches the CLI

Read AGENTS.md, pulled main (up to date at a726065). No unchecked ROADMAP
items existed, and the standing triage task had real work waiting: three
open pull requests from August 2026 (#1 test-coverage claim of "18 passing
tests", #2 package-refactoring claim of "collection of scripts", #3 missing
tests/ directory) all described the pre-2.1.0 layout and were closed with a
detailed comment each — the restructure they proposed shipped months ago
(single zyracrypt package, tests/ wired via testpaths, 1,149 tests, ~98%
coverage, ruff/black/mypy CI gates), and the authors are invited to rebase
anything still missing. The round's development item (new ROADMAP entry,
Week 2): hybrid signing from the terminal — `zyracrypt hybrid-keygen` /
`sign` / `verify` wrapping 2.12.0's keypair-persistence API. keygen stores
the private half in a passphrase-encrypted 0600 bundle and publishes the
public half as JSON (curve/scheme/backend named); sign produces a
self-describing signature document over the file's actual bytes; verify is
fail-closed over the real bytes (VALID+exit 0 only unmodified; tampered
files/documents, foreign keys and missing files give INVALID/Error + exit
1; usage errors exit 2). Verification is level-agnostic and works without
any PQC backend (degraded-mode placeholder). The cli.py docstring gained a
subprocess doctest of the whole flow; 21 new tests (happy + every failure
path) take the suite to 1170 passed + 7 skipped; ruff, black (3 gated
files) and mypy (59 modules) all clean. Docs: docs/16 EN+AR gained a Hybrid
signing section (TOC renumbered 1–14), docs/07 names the commands, both
READMEs' CLI rows updated, examples/cli_demo.sh walks keygen → sign →
verify → tamper-rejection → wrong-passphrase rejection (executed green).
CHANGELOG Unreleased gained the Added entry. No PyPI upload (3/3 owns
releases).

### 2026-12-27 00:00 — testing & quality round (2/3): publish-gate repair + coverage to 100% on five modules

Read AGENTS.md, pulled main (up to date at cf26239 — the 1/3 round's CLI
hybrid-signing feature). Full suite green on arrival: 1170 passed +
7 skipped. Security review of the last five commits (the only code-bearing
one is the CLI hybrid feature): clean — passwords follow the
`-p`/`--password-stdin`/prompt contract, the private bundle stays
encrypted 0600, documents carry only public material with strict base64,
verify is fail-closed with every malformed-input branch exiting 1 via the
`main()` handler net, `algorithm_info` never steers verification.
pip-audit over the dependency tree: certifi PYSEC-2026-4320 resolved by
upgrading to >= 2026.10.18 (tooling-only transitive dep); pillow
CVE-2026-137940 still has no upstream fix (stego floor watch item
unchanged). Real-user acceptance: `python -m build` sdist+wheel, wheel
installed into a clean venv — import OK (2.12.0), SimpleCrypt text/bytes/
file roundtrips incl. an Arabic payload and wrong-password rejection, CLI
encrypt/decrypt, the full CLI hybrid keygen (0600 verified) -> sign ->
verify -> tamper-reject flow (after installing the optional quantcrypt
backend — PQ features stay opt-in by design), and all six examples/
scripts green: 9/9.

The round's headline find: the v2.12.0 release pushed unguarded
backend-dependent tests AFTER publish.yml had last run, so the NEXT
release would have broken the publish gate again — exactly the 7d0f199
failure class. Two violations fixed preventively (test: commit): the 21
tests in test_cli_hybrid_signing_2026_12_26.py and the cli.py docstring's
keygen->sign->verify doctest case both need a real PQC backend and now
skip without one, mirroring the established `_hybrid_backend_available`
guard. Pre-validated in a fresh bare venv (`pip install -e . + pytest`):
exit 0, zero failures, 30 targeted skips. Coverage round: 44 new tests in
test_quality_round_2026_12_27.py lift cli.py, doctor.py,
secure_enclave_mpc.py and white_box_cryptography.py to 100% and
group_e2e_api.py to 99% (only `app.run()` — unrunnable in a test —
remains); suite 1214 passed + 7 skipped, total uncovered lines 167 -> 104.
CHANGELOG Unreleased gained Fixed/Tests/Security entries. No PyPI upload
(3/3 owns releases).

### 2026-12-27 02:00 — docs & release round (3/3): v2.13.0 published, docs re-verified to 13/13

Read AGENTS.md, pulled main (up to date at 1dfc661 — the 2/3 round's
publish-gate guards + coverage round; the 1/3 round's CLI hybrid-signing
feature had landed as cf26239). Changes since the 2.12.0 release: one
feature commit (terminal hybrid signing), one test/quality commit, docs
commits — a minor bump is warranted. Released 2.13.0 by the book: version
bumped in pyproject.toml and zyracrypt/__init__.py together, CHANGELOG
Unreleased converted to [2.13.0] — 2026-12-27, full suite green before
anything moved (1214 passed + 7 skipped, exactly the 2/3 round's baseline;
ruff and the three black-gated files clean), sdist+wheel built (metadata
checked: 2.13.0, Requires-Python >=3.10), twine upload succeeded, PyPI
JSON polled until info.version == 2.13.0, main + annotated tag v2.13.0
pushed, GitHub Release created via API (id 498713588) — publish.yml then
ran on the release event and completed successfully (idempotent upload
skipped, as designed), with CI and the Security workflow green on the
release commit.

Docs expansion: a 13-check verification script re-ran every README/docs
example against the released package — the nine 2.12.0 checks plus the new
CLI signing surface: examples/cli_demo.sh end to end, all five examples/
*.py, and a docs/16-keyed CLI walkthrough proving each documented claim on
real output (0600 on the bundle, randomized double-sign both-valid,
rename-is-harmless, tamper/foreign-key/missing-arg exit codes 1/1/2, and
the signature-document anatomy field by field: format, version,
basename-only file, size, sha256, signatures.classical/pq, algorithm_info).
13/13 PASS. Depth added: docs/16 EN + AR gained "The signature document" /
"تشريح مستند التوقيع" — the verified field map, the public-material-only
property (algorithm_info never steers verification), and measured sizes
(~6.5 KB signature document, ~3.7 KB public-keys document at level 128).
Feature-documentation completeness for 2.13.0: guide (docs/16 EN+AR) +
example (examples/cli_demo.sh + README/README_AR rows) + API reference
(docs/07) all present and re-validated. CHANGELOG gained an Unreleased
Docs entry. No code changes this round; suite untouched at 1214 + 7.

### 2026-12-27 06:00 — development round (1/3): the signing commands learn --json

Read AGENTS.md, pulled main (up to date at 0df5baf — the 3/3 round's v2.13.0
docs commit). ROADMAP had no open items, so the round added a Week 2 entry
and implemented it: machine-readable JSON output for the hybrid signing
commands — the natural continuation of the terminal-signing story, following
the `doctor --json` / `benchmark --json` pattern already in the CLI.

Implementation (zyracrypt/cli.py): `--json` on hybrid-keygen (summary
object: bundle, public document, level, classical/pq, backend), on sign
(signed path, signature document, size, sha256) and on verify (a verdict
object for EVERY outcome: valid true with file/size/sha256/algorithm/
sig_document, valid false with reason or error; digest mismatch carries
recorded_sha256). Design contract: exit codes stay exactly 0/1/2, human
output is byte-for-byte unchanged without the flag, and JSON-mode errors go
to stderr as {"error": "..."} — including the wrong-passphrase and
missing-document paths that used to fall through to the main() net (caught
locally now so the scripted channel stays parseable). No crypto or
persistence code touched; purely an output-layer feature.

Tests: 18 new in tests/test_cli_json_output_2026_12_27.py — happy paths for
all three commands with field-by-field JSON assertions, failure paths
(unwritable bundle/public/sig document, missing input, wrong passphrase —
JSON on stderr with exit 1), every fail-closed verify outcome (tampered
file with recorded_sha256, foreign public key, malformed signature
document, non-JSON document, missing sig/public documents, missing input),
text-mode-unchanged regressions for keygen and verify, and a JSON-driven
keygen -> sign -> verify pipeline. All backend-guarded like the sibling
signing tests (publish-gate lesson retained). Full suite: 1232 passed +
7 skipped; ruff, black (3 gated files) and mypy (59 modules) clean.

Docs: docs/16 EN+AR gained the --json option rows, JSON output samples and
a "Machine-readable verdict" / "حكم قابل للبرمجة" section with both script
recipes (plain exit-code gate and jq -e '.valid == true'); docs/07's CLI
paragraph names the new flag and its contract; README + README_AR CLI rows
mention it; examples/cli_demo.sh gained two scripted verdict checks (the
tampered-file one needed a pipefail-aware `|| true` inside the pipe — verify
exits 1 by design there, a useful scripting note now encoded in the demo).
CHANGELOG Unreleased gained the Added entry. No PyPI upload (3/3 owns
releases).

### 2026-12-28 00:00 — testing & quality round (2/3): the clean-venv user test that found three real defects

Read AGENTS.md, pulled main (up to date at 6eca7be — the 1/3 round's
--json commit). Full suite first: 1232 passed + 7 skipped, exit 0
(the missing summary line under `pytest -q` turned out to be `-qq`
verbosity from addopts + explicit flag, not a broken run).

Real-user test (`python -m build` -> clean venv -> wheel): bare install
13/13 checks DESIGNED, but the hybrid commands were the failure —
`zyracrypt hybrid-keygen` raised a raw `RuntimeError` traceback, `sign` /
`verify` likewise, and `examples/hybrid_signing_persistence.py` crashed
the same way. Three defects, all fixed this round:

1. No-backend UX: all three hybrid subcommands now build the engine
   through `cli._build_hybrid_engine` and exit 1 with one actionable line
   (`no post-quantum backend available ... pip install "zyracrypt[pqc]"`),
   each through its own channel — keygen/sign via stderr (text or
   `{"error": ...}` JSON), verify via its fail-closed `{"valid": false,
   "error": ...}` stdout verdict in `--json` mode. Engine's own
   RuntimeError untouched.
2. Broken install path: the `pqc` extra shipped only liboqs-python, which
   the engine never probes (it probes quantcrypt/pqcrypto) — the
   documented `pip install "zyracrypt[pqc]"` could never enable hybrid
   signing. The extra now includes quantcrypt on Linux; verified end to
   end in the venv (`backend: quantcrypt`, 16/16 checks).
3. A docs claim that contradicted the code: docs/16 (EN+AR) promised a
   degraded `backend: fallback` mode that worked with NO backend; the
   engine has raised RuntimeError before that (unreachable since v2.1.0)
   fallback since day one — and a placeholder PQ side in a "hybrid"
   signature would silently be classical-only, so fail-closed is right and
   the claim was wrong. Guide paragraphs (EN+AR), the sample outputs
   (real capture: `backend: quantcrypt`), the verify error sections, both
   READMEs (install row + liboqs FAQ) corrected; the example now skips
   cleanly with an install hint.

Security review of git log -5: the --json output layer leaks no secrets
(public material only), the passphrase contract (`-p` / `--password-stdin`
/ prompt, mutually exclusive) is unchanged, main()'s error net intact.
pip-audit on the venv's REAL dependency tree: exactly one finding — the
known pillow CVE-2026-137940 watch item (no upstream fix; stego floor).
The 554 findings from a naive global scan belong to sandbox tooling, not
to the package.

Coverage round: 98% -> 99% (misses 106 -> 59) via 42 targeted tests in
tests/test_coverage_round_2026_12_28.py (group-E2E guards, key-store
atomic-save cleanup, KMS-pepper paths, KDF fast-fails + PAKE failure,
Argon2 salt normalisation, Paillier edges + subtraction, threshold
aggregation, IBE guards, stego delimiter error, CLI JSON bundle error);
core_cryptography was already 100%. Plus 10 tests in
tests/test_pq_backend_ux_2026_12_28.py pinning the no-backend channels.
`if TYPE_CHECKING:` joined coverage exclude_lines. One test-infra lesson
encoded: fixtures must not be imported across test modules under pytest 9
(collection-order dependent) — the new module owns its `workspace`
fixture. Suite: 1284 passed + 7 skipped; ruff (package gate), black
(3 gated files), mypy (59 modules) clean. No version bump (2/3 round;
3/3 owns releases) — release note material collected in CHANGELOG
Unreleased. No PyPI upload.

### 2026-12-28 02:00 — docs & release round (3/3): v2.14.0 published, every documented example re-executed

Read AGENTS.md, pulled main (up to date at 1af2e14 — the 2/3 round's
fix/coverage commit). Two main-only commits since v2.13.0: the 1/3 round's
`feat(cli)` --json output (6eca7be) and the 2/3 round's `fix(cli)`
no-backend UX + [pqc] extra + coverage 99% (1af2e14) — one feature present,
so the bump is **minor: 2.13.0 -> 2.14.0** in pyproject.toml +
zyracrypt/__init__.py, CHANGELOG Unreleased dated as [2.14.0] — 2026-12-28.

Release executed per AGENTS.md steps 10-15: full suite **1284 passed +
7 skipped** (the `pytest -q` no-summary trap from the 2/3 round was
addopts+flag = -qq verbosity, not a failure), ruff/black clean,
`python -m build` -> sdist+wheel, twine upload with the .env token (never
displayed), `pypi.org/pypi/zyracrypt/json` -> latest 2.14.0 (2 files, after
one CDN-cache retry), commit 0c637a9 pushed and verified via the GitHub
API, annotated tag v2.14.0 pushed, GitHub Release created via API (id
499860076, notes generated from the 2.14.0 changelog section; no
target_commitish on an annotated tag), publish.yml ran on the release event
and **skipped idempotently** (version already on PyPI), Security workflow
green, CI green on 0c637a9.

Docs accuracy sweep (the round's mandate): a 23-check verification script
re-executed every documented example and claim against the released
package — **23/23 PASS**. The 2.13.0 baseline checks (SimpleCrypt
text/bytes/file incl. the default `<path>.zc` output, the docs/02
EncryptionFramework AES-GCM pattern, wrapped-DEK envelope roundtrip,
cross-level 192, 0600 on create+overwrite, algorithm_info, all six
examples/*.py + cli_demo.sh end to end, the CLI walkthrough with randomized
double-sign / rename-harmless / tamper-foreign-usage exits 1/1/2,
signature-document anatomy) plus the 2.14.0 additions: `--json` output
anatomy of all three hybrid commands field-by-field (incl. the
recorded_sha256-only-on-digest-mismatch rule), the fail-closed no-backend
contracts in text+JSON channels (backend flags monkeypatched off around
real CLI invocations; note verify runs its document checks BEFORE engine
construction, so artifact-free probes hit "missing file" errors — the
contract check pre-builds real artifacts), and the [pqc] extra verified in
the wheel METADATA (quantcrypt>=1.0.0, sys_platform == "linux").

Accuracy fixes found by the sweep: docs/05 and docs/07 still carried the
"degraded backend: fallback works without any PQC library" wording the 2/3
round had corrected in docs/16 and the READMEs. Code-truth review
(hybrid_pqc_enhanced.HybridPQCEngine._init_pq_algorithms): with no library
the constructor raises before any engine exists; `library_used ==
"fallback"` is reachable only when a library IS importable but its
KEM/signature classes fail to match (the quantcrypt class-name-drift
scenario), and the "Failed to initialize" RuntimeError is a defensive guard
real environments never hit (pq_kem is always set). docs/05's section is
now "سلم التوافر ووضع المحاكاة" with the corrected trigger table and a
reachability note; docs/07's CLI paragraph states the 2.14.0
fail-closed/backend-required behavior instead of "verify works without a
PQC backend", and the HybridPQCEngine note + hybrid_sign return description
now describe the real PARTIAL degradation (backend present, ML-DSA handle
missing -> only the PQ side becomes a hash derivative; classical ECDSA
stays real). A static consistency check pins the old claims as gone.
CHANGELOG gained a Docs section under [2.14.0]. Suite untouched (docs-only
round) — 1284 passed + 7 skipped still the baseline. No second PyPI upload
(2.14.0 already live; publish.yml owns release-event builds).

### 2026-12-28 06:00 — development round (1/3): KeyManager's PQC wiring repaired + coverage to 99.8%

Read AGENTS.md, pulled main (up to date at 2f0820b — the 02:00 docs round).
Sandbox had been recycled since 02:00: reinstalled
`pip install -e ".[api,stego,dev]"`. ROADMAP has zero open checkboxes (all
26 done), so per AGENTS.md ("next unchecked item or open issues") the round
took the highest-value measurable work: the coverage sweep from the 2/3
round left 58 misses, and inspecting them uncovered a REAL bug.

The bug: `key_manager.py` imported `PostQuantumCryptographyUnit` from the
pre-2.1.0 absolute path (`post_quantum_cryptography.` as a top-level
package) — the same migration-defect class the 2.3.1 round fixed for
GroupE2EEncryption and that `encryption_framework.py` already does right
(relative import). Consequence: `PQC_AVAILABLE` was False forever and the
documented `generate_pqc_key_pair()` / `simulate_qkd()` raised
NotImplementedError in every environment since 2.1.0. Fixed with the
relative import; the placeholder unit is now honestly documented at every
layer (class docstring, both method docstrings, docs/07 KeyManager note):
dummy material for interface compatibility/testing, never real PQ
protection — consistent with the project's fail-closed posture (no silent
placeholder masquerading as a real backend). mypy now resolves the unit as
a real type, so the defensive `except ImportError` branch needed
`type: ignore[assignment,misc]` plus `pragma: no cover` (it cannot fire —
the unit is in-package and stdlib-only).

Coverage round: 58 -> 13 misses (99% -> 99.8%, 6753 statements) via 41
tests in tests/test_dev_round_2026_12_28.py. Iteration lessons worth
recording: (1) several first-draft tests passed without hitting their
target lines — `create_computation` starts computations INITIALIZED so
execute_secure_function returns False at the status gate before ever
reaching the no-shares branch (the fix advances the status explicitly);
(2) the wrapped-key import's `for level in KeyStorageLevel: ... else:
STANDARD` match branch is unreachable by construction (the loop condition
duplicates the `KeyStorageLevel(value)` lookup that already failed) —
documented as dead defensive code, not poked with contrived tests;
(3) the shrunken-salt Argon2 normalization case must expect False (padding
changes the key material, unlike truncation which recovers it). Also:
`ThresholdSigner`'s four abstract `pass` bodies became `raise
NotImplementedError` (clearer half-implementation failures; already in the
coverage exclude list), and `pqc_cryptography`'s liboqs probe line carries
`pragma: no cover` like its sibling except branch. Remaining 13 misses =
environment-dependent import guards (quantcrypt/pqcrypto/zxcvbn/boto) + the
one unreachable branch above.

Suite: **1324 passed + 7 skipped** (was 1284 + 7); ruff, black, mypy clean.
CHANGELOG gained an Unreleased section (Fixed + Tests). docs/07 KeyManager
section documents the repair and the placeholder semantics. No version
bump (1/3 round; 3/3 owns releases and will ship this as 2.14.1 or fold it
into the next minor). No PyPI upload.

### 2026-12-29 02:00 — docs & release round (3/3): 2.14.1 shipped — KeyManager PQC repair released

Read AGENTS.md, pulled main (up to date at c283fb6 — the 06:00 dev round's
style/test follow-ups). Since v2.14.0 the tree carried exactly one real
change plus three test-only commits: the KeyManager PQC unit import repair
(4f913b8) and the dev round's importorskip guard + two style commits. Per
rule 3 (patch for fixes) that consumed the dev round's [Unreleased]
CHANGELOG section as **2.14.1**: version bumped in pyproject.toml AND
zyracrypt/__init__.py, CHANGELOG section dated 2026-12-29. Suite green
before any push: **1324 passed + 7 skipped** (152s), ruff and black gates
clean locally (the sandbox had rotated again — reinstalled the editable
install with extras plus build/twine; ruff/black/mypy came back at newer
versions, gates still pass).

Build & publish: sdist + wheel (zyracrypt-2.14.1) verified for metadata
(Name/Version/extras/[pqc] quantcrypt linux marker) before upload; twine
upload OK; pypi.org JSON showed latest=2.14.1 (2 files) on the second poll
(~25s CDN lag, same as last round). Tag v2.14.1 (annotated) pushed;
GitHub Release id 501269016 created via API from the annotated tag (no
target_commitish, per the 422 lesson). publish.yml runs on the release
event and is expected to skip the PyPI upload safely (version exists).

Docs re-verification: the 2.14.0 23-check script was carried over and
extended with 2 new checks pinning the 2.14.1 fix surface — (24) the
repaired KeyManager actually runs generate_pqc_key_pair("Kyber512") ->
the documented dummy tuple and simulate_qkd(32) -> 32 random bytes, while
the no-unit path (pqc_unit = None) still raises NotImplementedError with
the documented message; (25) docs/07's repair note, the KeyManager/unit
docstrings and the placeholder-unit section all state the same
dummy-material posture. Result **25/25 PASS** (script:
scripts/docs_verify_2141.py). docs/07 and CHANGELOG were already accurate
from the dev round — this round adds no stale claims to correct.
ROADMAP: all 26/26 items remain done; coverage sits at 99.8% (13 misses =
environment-dependent import guards + one unreachable defensive branch).
No PyPI re-upload after this docs commit (2.14.1 already live; publish.yml
owns release-event builds).

### 2026-12-29 02:00 — docs & release round (3/3), addendum: release gate restored after a publish.yml collection failure

The first v2.14.1 release event run failed at "Run test suite first"
(run 52354476292) before its idempotent skip could fire. Root cause:
the 06:00 dev round's test file imported `GroupE2EAPI` at module level
(flask = the optional `[api]` extra) and two bundle-loader tests built
real `HybridPQCEngine`s, while `publish.yml` deliberately tests the
minimal install (`pip install -e .` + pytest) as a
minimal-environment gate — that gate held for every previous release
and caught a real regression this time. Fix (bede456): function-level
`pytest.importorskip` guards on the three affected tests, following the
suite's established convention (the file's other 40+ tests stay
active). Verified by replicating the exact failing step locally in a
fresh venv (wheel + pytest only): 1057 passed + 94 skipped, exit 0;
full env unchanged at 1324 passed + 7 skipped. A workflow_dispatch run
of publish.yml on the fixed HEAD (run 52356255859) is fully green:
test -> build -> twine check -> idempotent skip (2.14.1 already on
PyPI, upload correctly skipped). CI green on a6d423f and bede456.
Lesson recorded for future rounds: the suite must collect and pass
with package + pytest alone — guard optional-extra imports at the
point of use, never at module scope.

### 2026-12-29 06:00 — development round (1/3): EnhancedAlgorithmManager's dead advanced-features import repaired — the migration-defect class closed for good

Read AGENTS.md, pulled main (up to date at 5fcc988 — the 02:00 release
round). ROADMAP has zero open checkboxes, so per AGENTS.md ("next unchecked
item or open issues") the round ran a systematic audit for the
migration-defect class instead of waiting to stumble on a fourth instance:
an AST walk over every module flagging absolute top-level imports whose
first segment matches one of the six in-package subpackages. Result: exactly
one file left — core_cryptography/enhanced_algorithm_manager.py, importing
advanced_features.ibe_cryptography / advanced_features.pqc_cryptography /
key_management.enhanced_key_manager through pre-2.1.0 top-level paths.

Impact (verified empirically, from a pip-installed context): the
try/except made the dead wiring look graceful, but
ADVANCED_FEATURES_AVAILABLE was False in EVERY environment — no top-level
advanced_features package has existed since the 2.1.0 migration, so even
repo-root runs took the degraded branch. Consequences since 2.1.0:
create_hybrid_encryption_scheme(QUANTUM_RESISTANT) crashed with
TypeError 'NoneType' object is not callable, the PQC trio stayed None for
the wrong reason (dead import, not missing liboqs), and the QR encryption
path was unusable. Same silent-feature-killer shape as GroupE2EEncryption
(2.3.1) and KeyManager (2.14.1) — this was the third and last instance.

The repair mirrors the 2.14.1 KeyManager fix (relative imports, defensive
except pragma'd with type: ignore) plus one design improvement the KeyManager
case taught us: the PQC classes fail closed in their constructors
(_require_oqs raises the documented install-hint ImportError), so the
manager now separates import health (flag True everywhere) from backend
availability (construct the trio inside try/except ImportError ->
all-or-nothing None). This keeps the classical paths universal (no
construction crash for liboqs-less users) while making the degradation
honest. Bonus latent-bug fix on the QR encryption path: key generation and
encapsulation now use the SAME recommended KEM — previously a Kyber1024
keypair (the QR ranking winner) was handed to the manager's default Kyber512
hybrid encryptor, unusable with a real backend.

Tests: 12 new in tests/test_dev_round_2026_12_29.py — flag True at repo root
AND from a neutral cwd (subprocess + PYTHONPATH, pip-user simulation), alive
QR scheme planning (pure select_pqc_algorithm), fail-closed degradation
(all-or-nothing trio, install-hint ImportError on the QR encrypt path),
same-algorithm wiring pinned with recording fakes, IBE dispatch with/without
a manager, and — the headline guard — a package-wide AST audit that fails
the suite if ANY module ever imports an in-package subpackage absolutely
again. Two stale test sites updated: the coverage-round2 reload test now
injects at the in-package import targets (top-level injection is dead to
relative imports) and restores the module __dict__ wholesale instead of
reload-back — uncovered en route: importlib.reload re-executes in the SAME
dict, so the old reload-back re-created Enum identities visible to
previously-bound methods, a latent cross-file pollution that only stayed
invisible because alphabetical file order ran test_core_coverage first
(the 2/3-style pytest ordering exposed it immediately; fixed so ANY file
order is safe). test_core_coverage's absent-trio comment corrected.

Suite: **1336 passed + 7 skipped** (was 1324 + 7); minimal-install gate
1069 passed + 94 skipped (all 12 new tests run in both environments);
ruff, black, mypy (59 modules) clean. CHANGELOG Unreleased gained Fixed +
Tests; docs/18 section 6 gained the repair note with the post-repair
availability ladder. No version bump (1/3 round; 3/3 owns releases — this
ships as 2.14.2). No PyPI upload.

### 2026-12-30 02:00 — docs & release round (3/3): 2.14.2 shipped — EnhancedAlgorithmManager repair released + 100% API/guide documentation

Release round. Reviewed the changes since 2.14.1: exactly one commit — the
2026-12-29 06:00 development round's EnhancedAlgorithmManager dead-import
repair (`aac97eb`), already carrying CHANGELOG [Unreleased] (Fixed + Tests),
a docs/18 repair note and its ROADMAP progress entry. A real fix (the third
and last instance of the pre-2.1.0 migration-defect class) → patch bump
**2.14.1 → 2.14.2** in pyproject.toml + `zyracrypt/__init__.py` together;
CHANGELOG [Unreleased] consumed into `[2.14.2] — 2026-12-30`.

**Documentation is this round's depth contribution: EnhancedAlgorithmManager
documented at 100% for the first time.** The repaired manager had no API
reference entry and no guide section anywhere (the grep for its name across
docs/ hit only docs/18, ROADMAP and CHANGELOG). Added:

- docs/07-api-reference.md: a full `### EnhancedAlgorithmManager` section
  right after `### AlgorithmManager` — the post-repair availability ladder
  (imports healthy everywhere; classical paths + recommendation engine
  universal; the QR scheme plan alive without liboqs via pure
  `select_pqc_algorithm`; the QR encrypt path requires `pip install
  zyracrypt[pqc]` and fails closed with the documented install-hint
  ImportError; the `pqc_kem/pqc_sig/pqc_hybrid` trio degrades all-or-nothing
  to None), the helper types (`SecurityLevel`, `CryptographicPurpose`,
  `AlgorithmRecommendation` with the 0.3/0.7 scoring weights), the
  constructor, all five public methods with signatures, a runnable
  no-backend example, and the exact no-backend `ImportError` text.
- docs/04-advanced-features.md: a guide subsection under chapter 4
  (Algorithm Agility) — same ladder in guide voice + a four-step worked
  example (recommend → encrypt via the classical path → QR plan →
  comparison) + a cross-link to the API reference.

Every claim is executed, not read: the round's verification sweep
(`scripts/docs_verify_2142.py`) carries over all 25 checks of the 2.14.1
matrix (version refs bumped) and adds 3 checks — the EnhancedAlgorithmManager
behavior sweep (flag True; AES-GCM rec at score 8.3; classical
encrypt_with_recommended_algorithm round surface; QR plan = Kyber1024 +
Dilithium5 without liboqs; trio None + the exact install-hint ImportError;
compat + comparison surfaces) and the two new docs sections (docs/07 statics
+ docs/04 example extracted from the fenced block and executed as written).
**The sweep earned its keep immediately: it caught a real SyntaxError in the
freshly written guide example — `b"بيانات حساسة"` is illegal Python (bytes
literals are ASCII-only) — fixed to `"بيانات حساسة".encode()` before
release.** 28/28 PASS.

Gates: full suite **1336 passed + 7 skipped** (unchanged from the dev round
— docs-only diff); minimal-install release gate reproduced with the freshly
built wheel: **1069 passed + 94 skipped**; black (3 gated files), ruff
(package) and mypy (59 modules) clean. `python -m build` → sdist + wheel;
twine upload (both files, 100%); PyPI JSON shows latest = 2.14.2 (two
files); commit `7d68c32` pushed and verified via the API; tag `v2.14.2`
pushed; GitHub Release id 502819286 created. publish.yml fired on the
release event (run 52583340611): **completed / success** — the minimal-install
test step passed, and the idempotent skip fired exactly as designed
("Publish to PyPI" skipped because 2.14.2 was already uploaded manually).
Main CI run 52583149206: success; Security (pip-audit + bandit): success.
No [Unreleased] remains in the CHANGELOG; the next round starts from a
clean slate.

### 2026-12-30 06:00 — development round (1/3): fail-closed hardening of data_protection + specialized_security — six silent-failure paths closed

ROADMAP's 26 items are all complete and there are no open issues, so the
round ran a deep adversarial audit of the two subpackages the recent rounds
touched least — `data_protection/` and `specialized_security/` (all six
modules read end-to-end, every candidate finding reproduced at runtime
before touching code). Systematic sweeps for insecure randomness, unsafe
deserialization, secret-leaking logs, CLI failure paths, key-length
validation, container robustness and stale legacy docs all came back clean
first — the six real defects below were what remained, and every one is a
**silent failure**: the code reported success (or did nothing loudly) where
it should have failed closed.

1. **`DataProtectionManager` + empty obfuscation key (fail-open)** —
   `if obfuscation_key:` made an explicit `b""` silently skip the XOR layer,
   exactly where its own `DataObfuscationUnit` raises
   `ValueError("XOR key cannot be empty.")`; a caller building the key from
   an unset environment variable got plaintext-identical "protected" data.
   Fixed with `if obfuscation_key is not None:` on both prepare and restore;
   `b""` now reaches the unit and fails with its documented `ValueError`.
2. **`restore_data_after_decryption` leaked raw `zlib.error`** — a wrong
   XOR key (or corrupt data, on either path) surfaced as an undocumented
   compression-internals exception; now re-raised as the documented
   `ValueError("De-obfuscation or decompression failed: wrong obfuscation
   key or corrupted data")` with the cause chained.
3. **`FileEncryptionManager` leaked `struct.error` on short containers** —
   `_unpack_field` unpacked the 4-byte length prefix BEFORE its only guard,
   so a 0-byte/2-byte container raised `struct.error` (not a `ValueError`
   subclass!) contradicting the docstring and the docs/07+docs/10 promise
   ("file shorter than the minimum → ValueError") that has stood since
   2.8.0. The truncation test in the old suite always truncated from the
   tail, landing in the guarded branch — that's how it survived 99.8%
   coverage. Guard prepended; the promise now holds for every malformed
   framing.
4. **`SecureDeletionUnit` reported success while the file survived** — the
   final `os.remove` failure was caught, logged and swallowed, so a
   permission problem after the three overwrite passes returned normally
   with the file still on disk. The `OSError` now propagates; the
   diagnostics-hygiene contract (nothing on stdout/stderr) is unchanged and
   its pinning test was updated to the new contract (name now
   `test_failed_remove_propagates_without_printing`) — the test's file-level
   mission is print-vs-logging, and the exception route satisfies it. Bonus:
   docs/10's batch-deletion workflow example now honestly records
   `success: False` for such files instead of a false `success: True`.
5. **`SecureSessionManager.created_at` stored process uptime** —
   `os.times().elapsed` is not a timestamp; any consumer doing
   `datetime.fromtimestamp()` or comparing with `time.time()` got nonsense.
   Now `time.time()`.
6. **`SteganographyUnit.embed_data`'s two silent-corruption paths** — a
   payload containing the reserved delimiter `b"#####END#####"` was
   silently truncated on extraction (verified: 25-byte payload → 4 bytes
   back, no error), and a `.jpg`/`.jpeg` output embedded "successfully"
   while JPEG compression destroyed the LSB bits (extraction then failed
   with a *misleading* "no embedded data" error). Both now raise a
   documented `ValueError` up front; the delimiter is exposed as
   `SteganographyUnit._END_DELIMITER` and the LSB framing is unchanged
   (backward-compatible with existing stego images).

**docs/07 ↔ code contract repair (user-facing docs defect):** the
SecureSessionManager section documented a fictional API —
`create_session(user_data, expiry_minutes=60)`, `get_session`,
`delete_session`, none of which exist (real surface: `create_session() ->
str`, `get_session_data`, `set_session_data`, `destroy_session`, `KeyError`
contracts) — every docs-driven user hit `TypeError`/`AttributeError`.
Rewritten to the real API with a runnable example, and the "comprehensive"
reference gained the two `specialized_security` classes it had never
covered: `SteganographyUnit` and `SecureDeletionUnit` (both new contracts
documented; the stego example executed against the real implementation).
The prepare/restore entries now state the empty-key/wrong-key contracts;
docs/10's stego note now says the library *enforces* the lossless-output
rule it previously only warned about.

Tests: 19 new in `tests/test_dev_round_2026_12_30.py` — every fix on both
paths (happy + failure), including zero-byte/two-byte/truncated-field
container probes, a full roundtrip proving the framing guard is
happy-path-safe, a failed-unlink erase with the file honestly kept, the
wall-clock `created_at` assertion, both stego guards, a Pillow-guarded stego
roundtrip, and a docs/07 ↔ code contract test. One stale pinning test
updated as described above.

Suite: **1355 passed + 7 skipped** (was 1336 + 7); minimal-install gate
(package + pytest): 1087 passed + 95 skipped (18/19 new tests run there —
the Pillow-guarded one skips without the `stego` extra); ruff (package),
black (3 gated files), mypy (59 modules) clean. CHANGELOG gained
[Unreleased] (Fixed + Documentation + Tests) for the 3/3 round to consume.
No version bump (1/3 round; 3/3 owns releases — this ships as 2.14.3).
No PyPI upload.

### 2026-12-31 00:00 — testing & quality round (2/3): stego silent-corruption root-caused to the missing whitelist, coverage pushed to 100%, pip-audit + real-user gates green

**Full suite green at session start:** 1355 passed + 7 skipped (exit 0) —
the 1/3 round's fail-closed hardening shipped with its tests intact.

**Security review (adversarial second look at `git log -5`, per
AGENTS.md's quality bar):** the round's own findings are the headline —

1. **`SteganographyUnit.embed_data`'s lossy *blocklist* was incomplete —
   two more silent-corruption paths reproduced at runtime.** The 2026-12-30
   round rejected `.jpg`/`.jpeg` up front, but the same failure class
   survived behind other suffixes:
   - `.webp` — Pillow's default save uses a lossy quality setting:
     `embed_data` returned success and `extract_data` then raised
     "No embedded data or delimiter not found" (payload destroyed);
   - `.gif` — palette quantization destroys LSB bits once the embedded
     image holds more than 256 distinct colors: with a 190-color noise
     source the embed "succeeded" and extraction failed the same way
     (the small-solid-color repro happened to round-trip by luck — the
     quantizer preserves exact colors while they fit the palette).
   Fix: the blocklist became a **proven-lossless whitelist**
   (`_LOSSLESS_SUFFIXES = (.png, .bmp, .tiff, .tif, .tga, .ppm)`); every
   suffix outside it is rejected before any pixel work with a
   `ValueError` that names the accepted suffixes, and unknown suffixes
   (`.dat`, no extension) get the same documented error instead of
   Pillow's raw "unknown file extension" exception. Each whitelist entry
   is proven lossless by an embed/extract roundtrip test on the shipped
   Pillow. The 2026-12-30 pin (`test_embed_rejects_lossy_output_format`)
   was updated to the broadened contract
   (`test_embed_rejects_non_lossless_output_format`).
2. **Automated scans:** `bandit -r zyracrypt` — 0 issues across 12,861
   lines. `pip-audit` on the dependency tree found 3 advisories: dnspython
   2.8.0 (2 CVEs) and idna 3.11 (PYSEC-2026-215) — both upgraded in the
   maintenance environment (2.9.2 / 3.22; they are transitive deps of the
   `email` extra and not pinned by the package, so fresh installs already
   resolve past them); pillow 13.0.0 CVE-2026-137940 has **no fixed
   release yet** (13.0.0 is the latest) — documented here as a known,
   unfixable-today advisory; pillow is an optional `stego`-extra
   dependency only.
3. **`import_wrapped_key`'s per-member `security_level` scan proved
   unreachable and removed** — a string matching a member's value exactly
   is always accepted by the enum constructor, so the scan's match branch
   could never execute (that is why it survived 99.8% coverage). Behavior
   unchanged and now pinned: unknown strings degrade to
   `KeyStorageLevel.STANDARD`, non-strings pass through.

**Coverage: 100% of the package — 0 missed lines** (was 99.8% / 13
misses). `core_cryptography` was already at 100% before this round; the
remaining misses were the five module-level import-guard flags
(quantcrypt, pqcrypto both spellings, boto3, zxcvbn) plus the unreachable
envelope branch. The guard except-branches are now executed by
fresh-namespace probes (`importlib.util.spec_from_file_location` under a
probe name): the module code runs with `sys.modules` masking the optional
dependency, so the real modules and their class bindings are never
mutated — chosen over `importlib.reload` because
`test_quantcrypt_backend_2026_12_25.py` pins `isinstance` checks against
module-level-bound adapter classes and a reload would rebind them.

Tests: 24 new in `tests/test_quality_round_2026_12_31.py` — the whitelist
contract (contents pin, per-suffix rejection of
`.webp`/`.gif`/`.jpg`/`.JPEG`/`.dat`/empty, the rejection message naming
the accepted suffixes, roundtrips through `.bmp`/`.tiff`/`.tif`/`.tga`/
`.ppm`), the five guard flags on their failure paths + the pre-1.0
pqcrypto spelling fallback (full package-chain stubs so the probe behaves
identically with and without pqcrypto installed), positive detection
pinned wherever the dependency exists, and the envelope
`security_level` pins.

Real-user gate: `python -m build` → wheel installed into a clean venv
(core, then core+`pqc`): `import zyracrypt`, `SimpleCrypt` text (Arabic
payload) and file roundtrips, the CLI (`-m zyracrypt.cli --help` and
`main()`), and all five `examples/*.py` scripts end-to-end — the
hybrid-signing example exercises the real PQC signing flow with the
`pqc` extra and prints its documented install hint without it.

Suite: **1379 passed + 7 skipped** (was 1355 + 7); minimal-install gate
(package + pytest): **1095 passed + 111 skipped** (24 new tests: 8 run
there, 16 skip without the extras); ruff (package gate), black (3 gated
files), mypy (59 modules) clean. CHANGELOG [Unreleased] extended (Fixed +
Changed + Tests) for the 3/3 round to consume. No version bump (2/3
round; 3/3 owns releases — this ships with the next version). No PyPI
upload.

### 2026-12-31 02:00 — docs & release round (3/3): 2.14.3 shipped — fail-closed hardening + stego lossless whitelist released

Release round. Reviewed the changes since 2.14.2: exactly two commits — the
2026-12-30 06:00 development round's fail-closed hardening of
`data_protection`/`specialized_security` (six silent-failure paths closed,
`0066583`) and the 2026-12-31 00:00 quality round's stego
proven-lossless-whitelist upgrade + unreachable envelope scan removal
(`0a5e369`) — both already carrying their CHANGELOG [Unreleased] entries
(Fixed + Changed + Documentation + Tests) and their ROADMAP progress
entries. Fixes only, no new features → patch bump **2.14.2 → 2.14.3** in
pyproject.toml + `zyracrypt/__init__.py` together; CHANGELOG [Unreleased]
consumed into `[2.14.3] — 2026-12-31`.

**Documentation accuracy sweep — this round's depth contribution.** The
round's verification sweep (`scripts/docs_verify_2143.py`) carries over all
28 checks of the 2.14.2 matrix (the 2.14.2-surface checks re-run as
regression sweeps; version refs bumped) and adds 4 checks executing the
2.14.3 surface as documented: the `SteganographyUnit` whitelist behavior
(whitelist contents pin, real PNG embed/extract roundtrip, rejection of
`.jpg`/`.jpeg`/`.webp`/`.gif`/`.dat`/no-extension each raising the
documented `ValueError` naming the accepted suffixes, delimiter payload
rejected, `_END_DELIMITER` exposure), the docs/07 stego claims (statics
plus the documented example block executed as written, `cover.png`
pre-created), the docs/10 stego note + the "إخفاء بيانات مشفرة" walkthrough
block executed end-to-end (JPEG cover → AES-GCM → LSB stego → extract →
decrypt → the original Arabic plaintext), and the `DataProtectionManager`
fail-closed contracts (empty-key `ValueError` on prepare AND restore,
None-key and keyed roundtrips, wrong-key `ValueError` instead of raw
`zlib.error`, docs/07 example's internal assert held).

**The sweep earned its keep again — two real docs bugs caught and fixed
before release:** docs/10's whitelist note omitted `.tif` (the code accepts
both spellings — `.png/.bmp/.tiff/.tif/.tga/.ppm` is the real tuple), and
the docs/10 encrypted-data walkthrough block used `os.urandom` and
`SteganographyUnit` without importing either — executed as written it
raised `NameError`; the block now carries `import os` and the
`SteganographyUnit` import. 32/32 PASS (after aligning two of the new
checks with the real documented message texts: the delimiter rejection
message says "delimiter" without the literal `b"#####END#####"` bytes, and
the docs/07 DPM example block prints nothing — its internal
`assert restored == {...}` is the verification).

Gates: full suite **1379 passed + 7 skipped** (exit 0; unchanged from the
quality round — docs-only + version-bump diff). Maintenance-environment
note: the recycled sandbox needed rehydration before the gates could run
(`pip install -e ".[dev]"`, `flask` + `flask-cors` for the api-extra tests,
pillow 11.3.0 → 13.0.0 to meet the 12.3.0 floor — the dependency-floor test
caught it immediately, exactly as designed). liboqs-python was attempted
for the PQC backend but cannot import without the native liboqs C library
(no cmake in the sandbox) — it was uninstalled to restore the clean
ImportError-based auto-skip posture; the suite totals match the canonical
1379 + 7 regardless. ruff (package gate), black (3 gated files) and mypy
(59 modules) clean. `python -m build` → sdist + wheel; twine upload (both
files, 100%); PyPI JSON shows latest = 2.14.3 (wheel + sdist); commit
`5169afd` pushed and the tag `v2.14.3` points at it; GitHub Release id
504381731 created. publish.yml fired on the release event — the idempotent
skip is expected to leave "Publish to PyPI" green-but-skipped since 2.14.3
was uploaded manually. No [Unreleased] remains in the CHANGELOG; the next
round starts from a clean slate.
