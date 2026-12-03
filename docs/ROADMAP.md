# ZyraCrypt Roadmap 🗺️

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
- [ ] 🟠 Replace remaining `print()` diagnostics inside library modules with `warnings`/`logging`
- [x] 🟠 Suppress or remove deprecated finite-field DH (FFDH) code path in `key_management/key_exchange.py` (CryptographyDeprecationWarning on import)
- [ ] 🟠 Add `pyupgrade`/`ruff` cleanups; unify docstring style across subpackages
- [ ] 🟢 Add a `Makefile` with `make test lint build` targets

## Week 2 — new capabilities (user-visible features)

- [ ] 🔴 `zyracrypt benchmark` CLI command + `docs/15` benchmarks update (AES vs ChaCha on this machine)
- [ ] 🔴 Streaming encryption API for very large files (chunked AES-GCM / ChaCha20 — no full-file buffering)
- [ ] 🟠 Key rotation helper: `SecureKeyStore.rotate(...)` with re-encryption of stored keys
- [ ] 🟠 `SimpleCrypt.encrypt_stream(reader, writer)` convenience wrapper on top of streaming
- [ ] 🟢 Fernet-compatible envelope (interoperate with `cryptography.fernet`)

## Week 3 — quality, security & docs depth

- [ ] 🔴 Run `pip-audit` + `bandit` in CI (weekly scheduled job) and fix findings
- [ ] 🔴 Property-based tests with `hypothesis` for SimpleCrypt round-trips
- [ ] 🟠 Sphinx API docs building in CI, published to GitHub Pages (`docs/` site)
- [ ] 🟠 Arabic translations for the three new guides (16, 17, ROADMAP)
- [ ] 🟠 `docs/07-api-reference.md` completion: every public class/method documented with signature + example
- [ ] 🟢 Add docstring doctest runs (`pytest --doctest-modules zyracrypt/simple.py zyracrypt/cli.py`)

## Week 4 — ecosystem & release polish

- [ ] 🔴 Coverage badge + upload coverage report in CI
- [ ] 🟠 `zyracrypt doctor` command: environment diagnostics (versions, backend, openssl, liboqs presence)
- [ ] 🟠 GitHub Pages landing page with quickstart + Arabic toggle
- [ ] 🟠 Type hints completion; `mypy` clean run in CI
- [ ] 🟢 Packaging extras review; trim heavy dependencies (make `pillow` optional — only needed for steganography)
- [ ] 🟢 Prepare v2.2.0 release with feature summary + announcement text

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

*(append one line per completed session — date, what, version if released)*
