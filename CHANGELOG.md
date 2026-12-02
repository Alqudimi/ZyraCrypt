# Changelog

All notable changes to ZyraCrypt are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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
  Full suite now: **145 passed + 1 justified PQC skip** (was 64 + 1 skip).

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
