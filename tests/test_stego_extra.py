"""Packaging contract tests for the optional ``stego`` extra (pillow).

The 2026-12-21 packaging round made ``pillow`` optional: only the LSB
steganography feature needs it, via ``pip install zyracrypt[stego]``. These
tests pin the behaviour from both directions:

- failure paths: embed/extract without pillow raise a helpful ``ImportError``
  (simulated through ``sys.modules`` so they pass with or without pillow
  installed), and a fresh interpreter can import
  ``zyracrypt.specialized_security`` with PIL blocked;
- wiring contracts: ``pyproject.toml`` ships pillow only as the ``stego``
  (and ``all``) extra, ``requirements.txt`` keeps a pillow-free core,
  doctor reports it as an optional extra, and ``ci.yml`` installs the extra
  for the test job while proving the lazy guard on a pillow-less clean
  install.
"""

import subprocess
import sys
from pathlib import Path

import pytest

from zyracrypt.specialized_security.steganography_unit import (
    SteganographyUnit,
    _load_image_module,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


# ---------------------------------------------------------------------------
# Failure paths: missing pillow must always raise a helpful ImportError
# ---------------------------------------------------------------------------


class TestLazyPillowGuard:
    def test_load_image_module_returns_pil_image_when_installed(self):
        """Happy path (pillow really installed): the real module comes back."""
        pytest.importorskip("PIL")
        Image = _load_image_module()
        assert hasattr(Image, "open")

    def test_load_image_module_without_pillow_raises_helpful_import_error(
        self, monkeypatch
    ):
        monkeypatch.setitem(sys.modules, "PIL", None)
        with pytest.raises(ImportError, match=r"zyracrypt\[stego\]"):
            _load_image_module()

    def test_embed_without_pillow_raises_import_error(self, tmp_path, monkeypatch):
        monkeypatch.setitem(sys.modules, "PIL", None)
        unit = SteganographyUnit()
        with pytest.raises(ImportError, match="pip install zyracrypt"):
            unit.embed_data(
                str(tmp_path / "in.png"), b"payload", str(tmp_path / "out.png")
            )

    def test_extract_without_pillow_raises_import_error(self, tmp_path, monkeypatch):
        monkeypatch.setitem(sys.modules, "PIL", None)
        unit = SteganographyUnit()
        with pytest.raises(ImportError, match="pip install zyracrypt"):
            unit.extract_data(str(tmp_path / "in.png"))

    def test_import_error_chains_the_original_cause(self, monkeypatch):
        monkeypatch.setitem(sys.modules, "PIL", None)
        with pytest.raises(ImportError) as excinfo:
            _load_image_module()
        assert excinfo.value.__cause__ is not None

    def test_subpackage_imports_and_instantiates_without_pillow(self):
        """Fresh interpreter, PIL blocked: import + construction must work.

        Guards the packaging promise that ``import zyracrypt.specialized_security``
        never touches pillow at module import time — the lazy guard fires only
        inside ``embed_data``/``extract_data``.
        """
        code = (
            "import sys\n"
            "sys.modules['PIL'] = None\n"
            "import zyracrypt.specialized_security as ss\n"
            "unit = ss.SteganographyUnit()\n"
            "assert sys.modules.get('PIL') is None, 'PIL imported at package import time'\n"
            "print('import-and-instantiate OK')\n"
        )
        result = subprocess.run(
            [sys.executable, "-c", code],
            capture_output=True,
            text=True,
            cwd=str(REPO_ROOT),
            timeout=120,
        )
        assert result.returncode == 0, result.stderr
        assert "import-and-instantiate OK" in result.stdout


# ---------------------------------------------------------------------------
# Wiring contracts: every packaging surface must keep pillow optional
# ---------------------------------------------------------------------------


class TestWiringContracts:
    def test_pyproject_core_dependencies_exclude_pillow(self):
        text = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        deps_block = text.split("dependencies = [", 1)[1].split("]", 1)[0]
        assert "pillow" not in deps_block
        assert "defusedxml" in deps_block

    def test_pyproject_ships_pillow_as_stego_and_all_extra(self):
        text = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
        stego_block = text.split("stego = [", 1)[1].split("]", 1)[0]
        assert "pillow>=13.0.0; python_version >= '3.11'" in stego_block
        assert "pillow>=12.3.0; python_version < '3.11'" in stego_block
        all_block = text.split("\nall = [", 1)[1].split("]", 1)[0]
        assert "pillow" in all_block

    def test_requirements_txt_keeps_pillow_out_of_the_core(self):
        text = (REPO_ROOT / "requirements.txt").read_text(encoding="utf-8")
        assert "pip install zyracrypt[stego]" in text
        for line in text.splitlines():
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            assert "pillow" not in stripped, (
                f"pillow must not be a core requirement line: {line!r}"
            )

    def test_doctor_treats_pillow_as_optional_stego_extra(self):
        from zyracrypt import doctor as doctor_module

        assert all(
            label != "pillow" and mod != "PIL" for label, mod in doctor_module._HARD_DEPS
        )
        extras = dict(doctor_module._OPTIONAL_EXTRAS)
        assert extras["stego"] == ("PIL",)

    def test_doctor_formatter_has_no_pillow_row_but_shows_stego(self):
        from zyracrypt.doctor import collect_diagnostics, format_diagnostics

        text = format_diagnostics(collect_diagnostics())
        assert "\n  pillow" not in text
        assert "stego" in text

    def test_steganography_module_defers_the_pillow_import(self):
        source = (
            REPO_ROOT / "zyracrypt" / "specialized_security" / "steganography_unit.py"
        ).read_text(encoding="utf-8")
        assert source.count("from PIL import") == 1
        helper_pos = source.index("def _load_image_module")
        import_pos = source.index("from PIL import")
        assert helper_pos < import_pos, "the only PIL import must live in the lazy loader"

    def test_ci_installs_stego_extra_for_the_test_job(self):
        ci = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        assert 'pip install -e ".[dev,api,database,email,stego]"' in ci

    def test_ci_clean_install_proves_the_lazy_guard(self):
        ci = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        start = ci.index("Clean-install import test")
        block = ci[start:ci.index("  lint:", start)]
        # the proof is only genuine when pillow is removed with the package
        assert "pip uninstall -y zyracrypt pillow" in block
        assert "import zyracrypt.specialized_security" in block
        assert '"zyracrypt[stego]" in str(exc)' in block
