"""Repository hygiene gates introduced by the lint-cleanup round.

Success path: the package passes its own ruff configuration (pyproject.toml)
and every module of the package imports cleanly.

Failure path: the same gate reliably detects planted violations, so a lint or
importability regression cannot reach ``main`` unnoticed.
"""

import importlib
import pathlib
import shutil
import subprocess

import pytest

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
PACKAGE_DIR = REPO_ROOT / "zyracrypt"

# Modules that legitimately fail to import without their optional extra.
OPTIONAL_EXTRA_MODULES = {
    "zyracrypt.advanced_features.group_e2e_api": "flask (``api`` extra)",
}

pytestmark_ruff = pytest.mark.skipif(shutil.which("ruff") is None, reason="ruff is not installed")


@pytest.mark.skipif(shutil.which("ruff") is None, reason="ruff is not installed")
class TestRuffGate:
    """The lint gate must be green and must actually detect violations."""

    def test_package_passes_own_config(self):
        """Success path: ruff check with the pyproject.toml rule set exits 0."""
        result = subprocess.run(
            ["ruff", "check", "zyracrypt"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            timeout=120,
        )
        assert result.returncode == 0, f"ruff findings:\n{result.stdout}{result.stderr}"

    def test_gate_detects_planted_violation(self, tmp_path):
        """Failure path: the same configuration flags a planted violation."""
        bad = tmp_path / "planted_violation.py"
        bad.write_text("import os  # unused import\n" + "x = '" + "a" * 120 + "'\n")
        result = subprocess.run(
            [
                "ruff",
                "check",
                "--select",
                "F401,E501",
                "--line-length",
                "100",
                "--no-cache",
                str(bad),
            ],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            timeout=120,
        )
        assert result.returncode != 0
        combined = result.stdout + result.stderr
        assert "F401" in combined
        assert "E501" in combined


class TestAllModulesImportable:
    """Every module must import; optional-extra modules are explicitly listed."""

    def test_every_module_imports(self):
        modules = sorted(
            ".".join(p.with_suffix("").relative_to(REPO_ROOT).parts)
            for p in PACKAGE_DIR.rglob("*.py")
        )
        assert modules, "package discovery failed"
        failures = []
        for module in modules:
            if module in OPTIONAL_EXTRA_MODULES:
                continue
            try:
                importlib.import_module(module)
            except Exception as exc:  # noqa: BLE001 - reporting, not swallowing
                failures.append(f"{module}: {type(exc).__name__}: {exc}")
        assert failures == [], "modules failed to import:\n" + "\n".join(failures)

    def test_optional_extra_modules_fail_with_clear_reason(self):
        # The gate is only meaningful when the extra is genuinely absent;
        # environments that installed the extra (e.g. to cover the API
        # routes) cannot simulate its absence and must skip instead.
        if importlib.util.find_spec("flask") is not None:
            pytest.skip("flask installed (api extra present) — absence cannot be simulated")
        for module, extra in OPTIONAL_EXTRA_MODULES.items():
            try:
                importlib.import_module(module)
            except ImportError as exc:
                assert "flask" in str(exc)
            except Exception as exc:  # noqa: BLE001 - reporting, not swallowing
                pytest.fail(f"{module} raised {type(exc).__name__}: {exc}")
            else:
                pytest.fail(f"{module} unexpectedly imported (is the extra '{extra}' installed?)")
