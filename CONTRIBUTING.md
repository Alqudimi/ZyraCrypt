# Contributing to ZyraCrypt 🔒

Thank you for your interest in making ZyraCrypt better! This document explains
everything you need — from a clean bug report to a merged pull request.

## Ways to contribute

| Way | How |
|---|---|
| 🐛 Report a bug | [Open an issue](https://github.com/Alqudimi/ZyraCrypt/issues/new?template=bug_report.md) |
| 💡 Suggest a feature | [Open a feature request](https://github.com/Alqudimi/ZyraCrypt/issues/new?template=feature_request.md) |
| 🔒 Report a vulnerability | **Privately** — see [SECURITY.md](SECURITY.md) |
| 📖 Improve docs | PR against `docs/` or `README.md` |
| 💻 Fix code | PR with tests (see checklist below) |

## Development setup (5 minutes)

```bash
git clone https://github.com/Alqudimi/ZyraCrypt.git
cd ZyraCrypt
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pytest                                               # must be all green
pytest --cov=zyracrypt --cov-report=term-missing     # with a coverage summary
```

CI always runs the suite with coverage: every run uploads a `coverage-report`
artifact (`coverage.xml` + browsable `htmlcov/`) from the Python 3.12 job, and
a dedicated `coverage-badge` job generates the shields-style SVG badge
(`ci/coverage_badge.py`) and pushes it to the `badges` branch — the badge the
README points at, refreshed on every push to `main`.

Optional feature extras: `pip install -e ".[pqc]"` enables post-quantum tests.

## Project layout

```
zyracrypt/                    # the installable package
  simple.py                   # SimpleCrypt (easy password-based API)
  cli.py                      # the `zyracrypt` command
  core_cryptography/          # AES-GCM, ChaCha20, RSA, ECDSA, framework
  key_management/             # generation, KDFs, storage, envelope, KMS
  post_quantum_cryptography/  # Kyber/Dilithium (optional liboqs)
  advanced_features/          # threshold, MPC, enclaves, homomorphic, ...
  data_protection/            # memory, compression, obfuscation
  specialized_security/      # files, sessions, deletion, steganography
tests/                        # pytest suite (run: pytest)
docs/                         # 18 guides + ROADMAP
examples/                     # runnable example scripts
.github/                      # CI, release workflow, templates
```

## Ground rules

1. **Tests are not optional.** Every change comes with tests; every PR must
   keep `pytest` green (CI runs it on Python 3.10–3.13).
2. **Never weaken security defaults.** If a change makes an attack easier,
   it will be rejected. When in doubt, open an issue first.
3. **No new crypto primitives from scratch.** Build on the audited
   `cryptography` / `pynacl` primitives (this is a hard rule for this repo).
4. **Docs count as features.** A new public API without documentation is a
   bug — update `docs/` and `CHANGELOG.md` in the same PR.
5. Style: `black` (line length 100) and `ruff` are **enforced in CI** (no
   `|| true` anymore): `black zyracrypt tests` · `ruff check zyracrypt`.
   The ruff rule set is `E`, `F`, `W`, `I`, `N`, `UP`, `D` (Google
   pydocstyle convention) — docstring summaries need terminal punctuation
   and a blank line before the description. Missing docstrings (D10x) are
   tracked as a ROADMAP item rather than failing the gate.

## Commit & PR conventions

- Conventional Commits: `feat: ...`, `fix: ...`, `docs: ...`, `test: ...`,
  `refactor: ...`, `chore: ...`.
- One logical change per PR; describe **why**, link the related issue.
- Fill in the PR template (checklist appears automatically).

## Versioning & releases

Semantic Versioning: MAJOR.MINOR.PATCH. Releases are tagged `vX.Y.Z`; the
release workflow builds and publishes to PyPI automatically. CHANGELOG.md
must be updated with every user-visible change.

## Recognition

Every contribution is credited in CHANGELOG.md. Thank you for helping make
cryptography accessible to everyone! 🙌
