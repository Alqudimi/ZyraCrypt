"""Tests for the CI coverage badge generator (ci/coverage_badge.py).

The badge generator is invoked by the ``coverage-badge`` CI job against the
``coverage.xml`` artifact produced by the test job. These tests pin both the
happy path (valid Cobertura reports of both attribute shapes, color
thresholds, SVG structure, end-to-end CLI run) and the failure paths
(missing file, malformed XML, wrong root element, non-numeric attributes,
empty reports, reports with no coverage attributes) so a regression in the
generator fails the suite instead of silently publishing a broken badge.

A workflow-contract test at the bottom guards the ``ci.yml`` wiring itself:
the coverage artifact upload and the badge job must stay present.
"""

from __future__ import annotations

import importlib.util
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
BADGE_SCRIPT = REPO_ROOT / "ci" / "coverage_badge.py"


def _load_badge_module():
    """Import ci/coverage_badge.py directly (it lives outside the package)."""
    spec = importlib.util.spec_from_file_location("coverage_badge", BADGE_SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


badge = _load_badge_module()


def _write_cobertura(tmp_path: Path, **attrs: str) -> Path:
    """Write a minimal Cobertura XML file with the given root attributes."""
    attr_text = " ".join(f'{key}="{value}"' for key, value in attrs.items())
    path = tmp_path / "coverage.xml"
    path.write_text(
        f"<?xml version='1.0'?>\n<coverage {attr_text} version='7.6.1'>\n"
        "  <sources><source>.</source></sources>\n</coverage>\n",
        encoding="utf-8",
    )
    return path


# ---------------------------------------------------------------------------
# Success paths
# ---------------------------------------------------------------------------


def test_parses_integer_attribute_shape(tmp_path):
    """Modern coverage.py emits lines-covered / lines-valid integers."""
    xml = _write_cobertura(tmp_path, **{"lines-covered": "841", "lines-valid": "1000"})
    assert badge.parse_coverage_percent(xml) == pytest.approx(84.1)


def test_parses_line_rate_fallback_shape(tmp_path):
    """Older reports may only carry the float line-rate attribute."""
    xml = _write_cobertura(tmp_path, **{"line-rate": "0.9123"})
    assert badge.parse_coverage_percent(xml) == pytest.approx(91.23)


def test_integer_shape_takes_precedence(tmp_path):
    """When both shapes exist the integer counts are used."""
    xml = _write_cobertura(
        tmp_path,
        **{
            "lines-covered": "50",
            "lines-valid": "100",
            "line-rate": "0.1",
        },
    )
    assert badge.parse_coverage_percent(xml) == pytest.approx(50.0)


@pytest.mark.parametrize(
    ("percent", "color"),
    [
        (100.0, "#4c1"),
        (90.0, "#4c1"),
        (89.9, "#97ca00"),
        (75.0, "#97ca00"),
        (74.9, "#dfb317"),
        (60.0, "#dfb317"),
        (59.9, "#fe7d37"),
        (40.0, "#fe7d37"),
        (39.9, "#e05d44"),
        (0.0, "#e05d44"),
    ],
)
def test_badge_color_thresholds(percent, color):
    """Color stops land exactly at 90/75/60/40; below 40 is red."""
    assert badge.badge_color(percent) == color


@pytest.mark.parametrize(
    ("raw", "displayed"),
    [(-5.0, "0%"), (0.0, "0%"), (84.1, "84%"), (84.6, "85%"), (150.0, "100%")],
)
def test_badge_svg_clamps_and_formats_value(raw, displayed):
    """Out-of-range percentages are clamped and the value is rounded."""
    svg = badge.badge_svg(raw)
    assert f"coverage: {displayed}" in svg
    assert f">{displayed}</text>" in svg


def test_badge_svg_structure():
    """The SVG is a complete, self-contained document with the chosen color."""
    svg = badge.badge_svg(84.0)
    assert svg.startswith("<svg")
    assert 'xmlns="http://www.w3.org/2000/svg"' in svg
    assert 'fill="#97ca00"' in svg  # 84% falls in the 75-90 green band
    assert svg.rstrip().endswith("</svg>")


def test_svg_grows_for_three_digit_percent():
    """A '100%' badge is wider than an '84%' badge (no text overflow)."""
    assert len(badge.badge_svg(100.0)) > len(badge.badge_svg(84.0))
    assert 'width="' in badge.badge_svg(100.0)


def test_cli_end_to_end_with_real_pytest_cov_report(tmp_path):
    """The script runs against a real pytest-cov report and writes the SVG.

    A genuine ``coverage.xml`` is produced with the installed pytest-cov on a
    tiny one-module run, so the generator is exercised against the exact
    artifact shape CI will hand it. Skipped when pytest-cov is absent (e.g.
    the bare-pytest environment the publish workflow tests in) — the
    generator itself is fully covered by the synthetic-report tests above.
    """
    pytest.importorskip("pytest_cov")
    module = tmp_path / "tiny_calc.py"
    module.write_text(
        "def add(a, b):\n"
        "    return a + b\n"
        "\n"
        "def never_called():\n"
        "    return 'uncovered'\n",
        encoding="utf-8",
    )
    test_file = tmp_path / "test_tiny.py"
    test_file.write_text(
        "import tiny_calc\n\n\ndef test_add():\n    assert tiny_calc.add(1, 2) == 3\n",
        encoding="utf-8",
    )
    out = tmp_path / "coverage.xml"
    pytest_run = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "--cov=tiny_calc",
            f"--cov-report=xml:{out}",
            "-q",
            "-p",
            "no:cacheprovider",
            str(test_file),
        ],
        cwd=tmp_path,
        capture_output=True,
        text=True,
    )
    assert out.is_file(), pytest_run.stdout + pytest_run.stderr

    badge_out = tmp_path / "coverage.svg"
    cli = subprocess.run(
        [
            sys.executable,
            str(BADGE_SCRIPT),
            "--xml",
            str(out),
            "--out",
            str(badge_out),
        ],
        capture_output=True,
        text=True,
    )
    assert cli.returncode == 0, cli.stderr
    assert badge_out.is_file()
    svg = badge_out.read_text(encoding="utf-8")
    assert svg.startswith("<svg")
    assert "%</text>" in svg
    assert "coverage badge written to" in cli.stdout
    # never_called() stays uncovered, so the badge must not claim 100%
    # (match the rendered value text, not the gradient's y2="100%" attribute)
    assert ">100%</text>" not in svg


# ---------------------------------------------------------------------------
# Failure paths
# ---------------------------------------------------------------------------


def test_missing_report_exits(tmp_path):
    """A missing coverage.xml fails the run with a clear message."""
    with pytest.raises(SystemExit) as excinfo:
        badge.parse_coverage_percent(tmp_path / "nope.xml")
    assert "not found" in str(excinfo.value)


def test_malformed_xml_exits(tmp_path):
    """Unparseable XML (e.g. truncated upload) fails instead of publishing 0%."""
    path = tmp_path / "coverage.xml"
    path.write_text("<coverage lines-valid='10'<", encoding="utf-8")
    with pytest.raises(SystemExit) as excinfo:
        badge.parse_coverage_percent(path)
    assert "malformed" in str(excinfo.value)


def test_wrong_root_element_exits(tmp_path):
    """A random XML file (not a Cobertura report) is rejected."""
    path = tmp_path / "coverage.xml"
    path.write_text("<?xml version='1.0'?><not-coverage/>", encoding="utf-8")
    with pytest.raises(SystemExit) as excinfo:
        badge.parse_coverage_percent(path)
    assert "unexpected root element" in str(excinfo.value)


def test_non_numeric_line_counts_exits(tmp_path):
    """Corrupted integer attributes fail the run."""
    xml = _write_cobertura(tmp_path, **{"lines-covered": "abc", "lines-valid": "100"})
    with pytest.raises(SystemExit) as excinfo:
        badge.parse_coverage_percent(xml)
    assert "non-numeric" in str(excinfo.value)


def test_zero_coverable_lines_exits(tmp_path):
    """An empty report (0 coverable lines) is an error, not 0%."""
    xml = _write_cobertura(tmp_path, **{"lines-covered": "0", "lines-valid": "0"})
    with pytest.raises(SystemExit) as excinfo:
        badge.parse_coverage_percent(xml)
    assert "no coverable lines" in str(excinfo.value)


def test_no_coverage_attributes_exits(tmp_path):
    """An XML with neither attribute shape fails with a helpful message."""
    path = tmp_path / "coverage.xml"
    path.write_text("<?xml version='1.0'?><coverage version='1.0'/>", encoding="utf-8")
    with pytest.raises(SystemExit) as excinfo:
        badge.parse_coverage_percent(path)
    assert "no line-coverage attributes" in str(excinfo.value)


def test_non_numeric_line_rate_exits(tmp_path):
    """A corrupted float line-rate fails the run."""
    xml = _write_cobertura(tmp_path, **{"line-rate": "not-a-number"})
    with pytest.raises(SystemExit) as excinfo:
        badge.parse_coverage_percent(xml)
    assert "non-numeric" in str(excinfo.value)


def test_cli_reports_error_on_missing_file(tmp_path):
    """The CLI surfaces the failure as a non-zero exit code."""
    result = subprocess.run(
        [
            sys.executable,
            str(BADGE_SCRIPT),
            "--xml",
            str(tmp_path / "missing.xml"),
            "--out",
            str(tmp_path / "out.svg"),
        ],
        capture_output=True,
        text=True,
    )
    assert result.returncode != 0
    assert "not found" in (result.stderr + result.stdout)


# ---------------------------------------------------------------------------
# CI workflow contract
# ---------------------------------------------------------------------------


def test_ci_workflow_uploads_coverage_and_publishes_badge():
    """ci.yml keeps the coverage report upload and the badge pipeline wired."""
    ci_yaml = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    # test job emits a machine-readable report
    assert "--cov-report=xml" in ci_yaml
    # the report is uploaded as a build artifact
    assert "coverage-report" in ci_yaml
    assert "actions/upload-artifact" in ci_yaml
    # a dedicated job generates the badge and pushes it to the badges branch
    assert "coverage-badge" in ci_yaml
    assert "coverage_badge.py" in ci_yaml
    assert "badges" in ci_yaml
