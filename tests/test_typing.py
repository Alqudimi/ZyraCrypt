"""Typing-gate regression tests (ROADMAP: "Type hints completion; mypy clean run in CI").

Pins the 2026-12-20 typing round:

* ``pyproject.toml`` keeps a real ``[tool.mypy]`` configuration and the CI
  workflow runs ``mypy zyracrypt`` as its own job (the wiring contract);
* every function/method in the package carries a return annotation, so the
  surface cannot silently regress to untyped;
* the public beginner API (``zyracrypt.simple``, ``zyracrypt.cli``,
  ``zyracrypt.doctor``) has fully annotated parameters and returns;
* when ``mypy`` is installed (it always is in the CI ``mypy`` job), the gate
  actually rejects un-annotated code instead of merely being configured.
"""

from __future__ import annotations

import ast
import importlib.util
import subprocess
import sys
from pathlib import Path
from textwrap import dedent

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKAGE_DIR = REPO_ROOT / "zyracrypt"

# ---------------------------------------------------------------------------
# Wiring contract: pyproject + CI
# ---------------------------------------------------------------------------


def _pyproject_text() -> str:
    return (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")


class TestMypyWiring:
    def test_pyproject_has_mypy_config(self) -> None:
        """The gate must be configured where the code lives."""
        text = _pyproject_text()
        assert "[tool.mypy]" in text, "[tool.mypy] section missing from pyproject.toml"
        assert "python_version = \"3.10\"" in text
        # The strictness flags that make the gate meaningful: any-return is an
        # error, unused type-ignores are errors (so stale ignores surface).
        assert "warn_return_any = true" in text
        assert "warn_unused_ignores = true" in text
        assert "warn_redundant_casts = true" in text

    def test_ci_runs_mypy_job(self) -> None:
        """CI must run ``mypy zyracrypt`` in a dedicated job."""
        ci = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        assert re_mypy_job(ci), "no mypy job found in ci.yml"

    def test_mypy_job_installs_real_dependencies(self) -> None:
        """The mypy job installs the package so third-party types are visible."""
        ci = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        job_start = ci.index("mypy:")
        job_text = ci[job_start:ci.find("coverage-badge:", job_start)]
        assert "pip install -e ." in job_text, (
            "mypy job must install the package with its dependencies"
        )
        assert "mypy zyracrypt" in job_text


def re_mypy_job(ci_text: str) -> bool:
    """True when ci.yml declares a mypy job that runs ``mypy zyracrypt``."""
    for line in ci_text.splitlines():
        stripped = line.strip()
        if stripped == "mypy:" and line.startswith("  "):
            return True
    return "run: mypy zyracrypt" in ci_text


# ---------------------------------------------------------------------------
# Annotation completeness
# ---------------------------------------------------------------------------


def _iter_python_files() -> list[Path]:
    return sorted(PACKAGE_DIR.rglob("*.py"))


class TestAnnotationCompleteness:
    def test_every_def_has_a_return_annotation(self) -> None:
        """No function or method in the package may lose its return type.

        This is the failure path for the "type hints completion" work: any
        def added without a return annotation trips here.
        """
        missing: list[str] = []
        for path in _iter_python_files():
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    if node.returns is None:
                        missing.append(f"{path.relative_to(REPO_ROOT)}:{node.lineno} {node.name}")
        assert not missing, (
            "functions without return annotations (typing regression):\n"
            + "\n".join(missing)
        )

    def test_public_beginner_api_is_fully_annotated(self) -> None:
        """SimpleCrypt / CLI / doctor callables: every arg and return typed."""
        import inspect

        import zyracrypt.cli as cli_mod
        import zyracrypt.doctor as doctor_mod
        import zyracrypt.simple as simple_mod

        checked = 0
        for module in (simple_mod, cli_mod, doctor_mod):
            for name, obj in vars(module).items():
                if name.startswith("_") or not callable(obj):
                    continue
                if inspect.isclass(obj):
                    if obj.__module__ != module.__name__:
                        continue  # re-exported stdlib/dependency types
                    targets = [
                        m for _, m in inspect.getmembers(obj, inspect.isfunction)
                        if not m.__name__.startswith("__") or m.__name__ == "__init__"
                    ]
                elif inspect.isfunction(obj):
                    targets = [obj]
                else:
                    continue
                for func in targets:
                    sig = inspect.signature(func)
                    untyped = [
                        pname for pname, param in sig.parameters.items()
                        if param.annotation is inspect.Parameter.empty
                        and pname not in ("self", "cls")
                    ]
                    assert not untyped, (
                        f"{module.__name__}.{name}: untyped parameters {untyped}"
                    )
                    assert sig.return_annotation is not inspect.Signature.empty, (
                        f"{module.__name__}.{name}: missing return annotation"
                    )
                    checked += 1
        assert checked >= 10, f"sanity: only {checked} public callables inspected"


# ---------------------------------------------------------------------------
# The gate really gates (failure path) — requires mypy on PATH
# ---------------------------------------------------------------------------

pytestmark_mypy = pytest.mark.skipif(
    importlib.util.find_spec("mypy") is None,
    reason="mypy not installed in this environment",
)


class TestMypyGateRejectsBadCode:
    @pytestmark_mypy
    def test_gate_flags_missing_return_annotation(self, tmp_path: Path) -> None:
        """A new un-annotated def actually fails ``mypy`` under our config."""
        bad = tmp_path / "bad_sample.py"
        bad.write_text(
            dedent(
                """
                def broken(x):
                    return x
                """
            ).lstrip(),
            encoding="utf-8",
        )
        result = subprocess.run(
            [sys.executable, "-m", "mypy", "--strict", str(bad)],
            capture_output=True,
            text=True,
            timeout=120,
        )
        assert result.returncode != 0, "mypy --strict accepted an un-annotated def"
        assert "missing a type annotation" in result.stdout + result.stderr

    @pytestmark_mypy
    def test_gate_flags_any_return(self, tmp_path: Path) -> None:
        """Returning Any from an Any-typed source fails under the repo config."""
        bad = tmp_path / "any_return.py"
        bad.write_text(
            dedent(
                """
                from typing import Any


                def source() -> Any:
                    return {}


                def sink() -> dict:
                    return source()
                """
            ).lstrip(),
            encoding="utf-8",
        )
        result = subprocess.run(
            [sys.executable, "-m", "mypy", str(bad)],
            capture_output=True,
            text=True,
            timeout=120,
        )
        assert result.returncode != 0, "mypy accepted a leaking Any return"
        combined = result.stdout + result.stderr
        assert "Returning Any" in combined

    @pytestmark_mypy
    def test_package_tree_passes_mypy(self) -> None:
        """The repo-configured gate is green over the package (happy path)."""
        result = subprocess.run(
            [sys.executable, "-m", "mypy", "zyracrypt"],
            capture_output=True,
            text=True,
            cwd=REPO_ROOT,
            timeout=300,
        )
        assert result.returncode == 0, (
            f"mypy failed over zyracrypt:\n{result.stdout}\n{result.stderr}"
        )
