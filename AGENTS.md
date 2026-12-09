# AGENTS.md — Operating Manual for AI Coding Agents (and humans)

> This file is the **single source of truth** for how ZyraCrypt is developed,
> tested, documented, and released. Any AI agent (ChatGPT, Claude, Copilot,
> Cursor, or the scheduled maintenance agents) working on this repository must
> read this file **first** and follow it exactly.

## Project identity (fixed — do not change without the owner's instruction)

| Field | Value |
|---|---|
| Package name (PyPI) | `zyracrypt` |
| Repository | https://github.com/Alqudimi/ZyraCrypt |
| Author / maintainer | **Abdulaziz Mohammed Alqudimi** |
| Email | **abodx1234freey@gmail.com** |
| License | MIT |
| Python support | 3.10, 3.11, 3.12, 3.13 |
| Branch | `main` |

## Repository facts (read before editing)

- The package lives in `zyracrypt/` — a **single** installable package with
  six subpackages. **Never** publish top-level packages again (the pre-2.1.0
  layout did that and it broke `import zyracrypt` for every pip user).
- `zyracrypt/simple.py` = `SimpleCrypt` (beginner API), `zyracrypt/cli.py` =
  the `zyracrypt` command. Both are covered by tests and documented.
- Tests: `pytest` from the repo root (config in `pyproject.toml`,
  `testpaths=["tests"]`). PQC tests auto-skip without `liboqs`.
- Docs: `README.md` (EN), `README_AR.md` (AR), `docs/00..18-*.md`,
  `docs/ROADMAP.md` (progress log), `CHANGELOG.md`.
- CI: `.github/workflows/ci.yml` (test matrix + lint).
  Release: `.github/workflows/publish.yml` (tag/release → PyPI, idempotent).

## Ground rules (hard constraints)

1. **Never weaken security defaults**: fresh salt+nonce per message,
   authenticated modes only, no key/IV reuse, no hand-rolled primitives.
   Build on `cryptography` / `pynacl`.
2. **All tests green before any push** — `pytest` must exit 0 (skips allowed).
3. **Version discipline**: `pyproject.toml` version and
   `zyracrypt/__init__.py::__version__` must always match. Bump:
   patch (fixes/docs) / minor (new features) / major (breaking).
4. **CHANGELOG.md updated in the same commit** as any user-visible change.
5. **Documentation is part of the feature**: new public API → update
   `docs/07-api-reference.md`, relevant guides, README feature table,
   and examples.
6. Never commit secrets, tokens, `.env` files, or key material. `.gitignore`
   already excludes them — verify with `git status` before pushing.
7. Commits: Conventional Commits (`feat:`, `fix:`, `docs:`, `test:`,
   `refactor:`, `chore:`). Keep commits atomic.

## Standard maintenance cycle (how to run a scheduled session)

```
1. cd /home/z/my-project/zyracrypt                 # local clone
2. git pull origin main                            # get latest
3. Choose work from docs/ROADMAP.md (next unchecked item) or open issues
4. Implement / fix / improve (respect the ground rules)
5. pytest                                          # must be green
6. Update CHANGELOG.md + docs affected by the change
7. git add -A && git commit -m "feat: <what>" && git push origin main
8. Verify: curl -s https://api.github.com/repos/Alqudimi/ZyraCrypt/commits?per_page=1
9. Log progress in docs/ROADMAP.md (append to Progress Log) and push that too
```

If the session's task is **docs & release**, continue with:

```
10. Bump version (see rule 3) in pyproject.toml AND zyracrypt/__init__.py
11. python -m build                                 # sdist + wheel in dist/
12. twine upload dist/* -u __token__ -p $PYPI_TOKEN # token from local .env
13. Verify: curl -s https://pypi.org/pypi/zyracrypt/json | head
14. git tag vX.Y.Z && git push origin vX.Y.Z
15. Create the GitHub Release (API or UI) pointing at the tag
    → publish.yml builds and uploads to PyPI automatically (idempotent:
      it skips versions that already exist on PyPI)
```

## Local environment notes (for the scheduled agent)

- Credentials: `/home/z/my-project/upload/.env` holds `GITHUB_TOKEN` and
  `PYPI_TOKEN`. Source it; never print values; never commit them.
- Git identity is already configured in the local clone
  (`Abdulaziz Mohammed Alqudimi <abodx1234freey@gmail.com>`) and the
  credential helper reads the token from that `.env` file automatically.
- The clone lives at `/home/z/my-project/zyracrypt`. If it disappears,
  re-clone: `git clone https://github.com/Alqudimi/ZyraCrypt.git
  /home/z/my-project/zyracrypt` and re-apply `git config user.name/email`
  as above.
- Build tools: `pip install build twine` if missing.

## Definition of "done" for a session

- [ ] `pytest` green (or green + justified skips)
- [ ] Changes pushed to `main` and visible via the GitHub API
- [ ] CHANGELOG.md updated
- [ ] docs/ROADMAP.md progress log appended
- [ ] (release sessions only) PyPI shows the new version; tag + GitHub
      release exist; CI is green on the pushed commit

## Quality bar

- New features need tests (happy path + failure path at minimum).
- New public functions need docstrings (what/args/returns/raises).
- `ruff check zyracrypt` and `black --check` (line length 100) are **hard CI
  gates** since the 2026-12-10 lint round — no `|| true` fallbacks. The ruff
  set is E/F/W/I/N/UP/D (Google docstring convention): summary on the first
  line, terminal punctuation, blank line before the description. D10x
  (missing docstrings), D200 and D401 are ignored by the gate.
- Docstring style: Google convention (Args:/Returns:/Raises:), matching the
  examples in `docs/07-api-reference.md`.
- Security-sensitive code changes deserve a second, adversarial look before
  pushing: what could go wrong with wrong input lengths, unicode, huge
  payloads, repeated calls?
