"""Pins the security gate introduced with the weekly pip-audit + bandit job.

The package-wide bandit invocation here mirrors the one in
``.github/workflows/security.yml`` so a finding that slips into the
source tree fails the test suite immediately, not just the weekly CI
job. The negative test pins that bandit actually detects vulnerable
code with the same configuration (guards against a misconfigured gate
that always exits 0). Both tests skip when bandit is not installed —
the CI security job runs it for real.
"""

import shutil
import subprocess
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]

BANDIT = shutil.which("bandit")

pytestmark = pytest.mark.skipif(
    BANDIT is None, reason="bandit not installed (security CI job runs it)"
)


def test_bandit_clean_on_package():
    """Happy path: the package passes the exact bandit gate CI uses."""
    result = subprocess.run(
        [
            BANDIT,
            "-c",
            "pyproject.toml",
            "-r",
            "zyracrypt",
            "-q",
        ],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert result.returncode == 0, (
        f"bandit found issues in zyracrypt (exit {result.returncode}):\n"
        f"{result.stdout[-2000:]}\n{result.stderr[-500:]}"
    )


def test_bandit_detects_vulnerable_code(tmp_path):
    """Failure path: the same configuration still flags vulnerable code."""
    vulnerable = tmp_path / "vulnerable_sample.py"
    vulnerable.write_text('x = eval("1 + 1")\n')

    result = subprocess.run(
        [BANDIT, "-q", str(vulnerable)],
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode != 0, "bandit did not flag eval() usage"
    assert "B307" in result.stdout or "B307" in result.stderr


def test_security_workflow_declares_weekly_schedule():
    """The security workflow stays wired: weekly cron + both tools present."""
    workflow = (REPO_ROOT / ".github" / "workflows" / "security.yml").read_text(
        encoding="utf-8"
    )
    assert "schedule:" in workflow
    assert "cron:" in workflow
    assert "pip-audit" in workflow
    assert "bandit" in workflow
