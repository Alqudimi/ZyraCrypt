#!/usr/bin/env python3
"""Generate a shields-style coverage badge SVG from a Cobertura coverage report.

The CI ``coverage-badge`` job runs this script against the ``coverage.xml``
produced by ``pytest --cov-report=xml`` and publishes the resulting SVG to
the ``badges`` branch, where the README badge points at it.

Usage:
    python ci/coverage_badge.py --xml coverage.xml --out coverage.svg

Exit codes:
    0 - badge written successfully
    1 - the report is missing, unreadable, malformed, or carries no usable
        line-coverage data (message printed to stderr)

The XML is the Cobertura dialect emitted by ``coverage.py`` (pytest-cov). The
line percentage is derived from the integer ``lines-covered`` / ``lines-valid``
attributes when present, falling back to the float ``line-rate`` attribute
(0.0-1.0) otherwise — both shapes have been emitted by different coverage.py
releases, so accepting both keeps the badge working across versions.
"""

from __future__ import annotations

import argparse
import math
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

#: Approximate glyph width (px) at the 11px badge font — matches the metrics
#: shields.io uses for its fixed-width label rendering.
_CHAR_WIDTH = 6.6

#: Coverage percentage thresholds mapped to shields.io palette colors.
#: At or above the threshold the higher color wins.
_COLOR_STOPS = (
    (90.0, "#4c1"),  # bright green
    (75.0, "#97ca00"),  # green
    (60.0, "#dfb317"),  # yellow
    (40.0, "#fe7d37"),  # orange
)

_COLOR_LOW = "#e05d44"  # red — below the lowest stop

_LABEL = "coverage"


def badge_color(percent: float) -> str:
    """Return the badge fill color for a coverage percentage.

    Args:
        percent: Coverage percentage, expected in the 0-100 range.

    Returns:
        A hex color string; higher coverage maps to a greener color.
    """
    for threshold, color in _COLOR_STOPS:
        if percent >= threshold:
            return color
    return _COLOR_LOW


def badge_svg(percent: float) -> str:
    """Render a flat shields-style SVG badge for the given coverage.

    Args:
        percent: Coverage percentage; values outside 0-100 are clamped.

    Returns:
        A complete SVG document string with a ``coverage`` label and the
        rounded percentage as the value (e.g. ``84%``).
    """
    pct = max(0.0, min(100.0, percent))
    value = f"{round(pct)}%"
    color = badge_color(pct)

    left_w = math.ceil(6 + _CHAR_WIDTH * len(_LABEL))
    right_w = math.ceil(6 + _CHAR_WIDTH * len(value))
    width = left_w + right_w

    # Text metrics are in a 10x coordinate space (font-size 110, scale(.1)).
    left_cx = int(left_w * 5)
    right_cx = int((left_w + right_w / 2) * 10)
    left_len = int(_CHAR_WIDTH * len(_LABEL) * 10)
    right_len = int(_CHAR_WIDTH * len(value) * 10)

    lines = [
        '<svg xmlns="http://www.w3.org/2000/svg" '
        f'width="{width}" height="20" role="img" aria-label="{_LABEL}: {value}">',
        f"  <title>{_LABEL}: {value}</title>",
        '  <linearGradient id="s" x2="0" y2="100%">',
        '    <stop offset="0" stop-color="#bbb" stop-opacity=".1"/>',
        '    <stop offset="1" stop-opacity=".1"/>',
        "  </linearGradient>",
        '  <clipPath id="r">',
        f'    <rect width="{width}" height="20" rx="3" fill="#fff"/>',
        "  </clipPath>",
        '  <g clip-path="url(#r)">',
        f'    <rect width="{left_w}" height="20" fill="#555"/>',
        f'    <rect x="{left_w}" width="{right_w}" height="20" fill="{color}"/>',
        f'    <rect width="{width}" height="20" fill="url(#s)"/>',
        "  </g>",
        '  <g fill="#fff" text-anchor="middle" font-family="Verdana,'
        'Geneva,DejaVu Sans,sans-serif" font-size="110" '
        'text-rendering="geometricPrecision">',
        f'    <text transform="scale(.1)" x="{left_cx}" y="150" fill="#010101" '
        f'fill-opacity=".3" textLength="{left_len}">{_LABEL}</text>',
        f'    <text transform="scale(.1)" x="{left_cx}" y="140" '
        f'textLength="{left_len}">{_LABEL}</text>',
        f'    <text transform="scale(.1)" x="{right_cx}" y="150" fill="#010101" '
        f'fill-opacity=".3" textLength="{right_len}">{value}</text>',
        f'    <text transform="scale(.1)" x="{right_cx}" y="140" '
        f'textLength="{right_len}">{value}</text>',
        "  </g>",
        "</svg>",
    ]
    return "\n".join(lines) + "\n"


def parse_coverage_percent(xml_path: Path) -> float:
    """Extract the line-coverage percentage from a Cobertura XML report.

    Args:
        xml_path: Path to a ``coverage.xml`` file produced by pytest-cov.

    Returns:
        The line coverage as a percentage in the 0-100 range.

    Raises:
        SystemExit: If the file is missing, unreadable, malformed, or
            carries no usable line-coverage attributes (a report with zero
            total lines is treated as an error rather than 0%).
    """
    if not xml_path.is_file():
        raise SystemExit(f"coverage report not found: {xml_path}")
    try:
        root = ET.parse(xml_path).getroot()
    except (ET.ParseError, OSError) as exc:
        raise SystemExit(f"malformed coverage report {xml_path}: {exc}") from exc

    if root.tag != "coverage":
        raise SystemExit(f"unexpected root element <{root.tag}> in {xml_path}")

    valid = root.get("lines-valid")
    covered = root.get("lines-covered")
    if valid is not None and covered is not None:
        try:
            total, hit = float(valid), float(covered)
        except ValueError as exc:
            raise SystemExit(f"non-numeric line counts in {xml_path}") from exc
        if total <= 0:
            raise SystemExit(f"report {xml_path} has no coverable lines")
        return 100.0 * hit / total

    rate = root.get("line-rate")
    if rate is not None:
        try:
            return 100.0 * float(rate)
        except ValueError as exc:
            raise SystemExit(f"non-numeric line-rate in {xml_path}") from exc

    raise SystemExit(f"no line-coverage attributes found in {xml_path}")


def main(argv: list[str] | None = None) -> None:
    """CLI entry point: parse a coverage report and write the badge SVG.

    Args:
        argv: Command-line arguments (defaults to ``sys.argv[1:]``).
    """
    parser = argparse.ArgumentParser(
        description="Generate a shields-style coverage badge from coverage.xml"
    )
    parser.add_argument("--xml", required=True, type=Path, help="path to coverage.xml")
    parser.add_argument("--out", required=True, type=Path, help="badge SVG output path")
    args = parser.parse_args(argv)

    percent = parse_coverage_percent(args.xml)
    svg = badge_svg(percent)
    args.out.write_text(svg, encoding="utf-8")
    print(f"coverage badge written to {args.out} ({round(percent)}%)")


if __name__ == "__main__":
    main(sys.argv[1:])
