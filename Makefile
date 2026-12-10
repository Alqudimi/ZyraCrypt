# ZyraCrypt developer workflow.
#
# Mirrors the CI gates exactly (ci.yml) and the AGENTS.md maintenance cycle:
#   make test    -> pytest (the full suite)
#   make lint    -> ruff (whole package) + black (the two files CI gates)
#   make build   -> python -m build (sdist + wheel into dist/)
#   make check   -> test + lint together
#   make clean   -> remove build artefacts and caches

.PHONY: test lint build check clean

test:
	pytest

lint:
	ruff check zyracrypt
	black --check --line-length 100 zyracrypt/simple.py zyracrypt/cli.py

build:
	python -m build

check: test lint

clean:
	rm -rf dist build *.egg-info .pytest_cache .ruff_cache
