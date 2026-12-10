"""Development-round tests: Makefile targets and the ``zyracrypt benchmark`` command."""

import json
import shutil
import subprocess
from pathlib import Path

import pytest

from zyracrypt.cli import main, run_cipher_benchmark

REPO_ROOT = Path(__file__).resolve().parent.parent

MAKE_MISSING = shutil.which("make") is None
MAKE_REASON = "GNU make not installed on this runner"


class TestMakefile:
    """ROADMAP Week 1: `make test lint build` targets wire the right tools."""

    @pytest.mark.skipif(MAKE_MISSING, reason=MAKE_REASON)
    def test_makefile_exists_at_repo_root(self):
        assert (REPO_ROOT / "Makefile").is_file()

    def _dry_run(self, *targets: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["make", "-n", *targets],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )

    @pytest.mark.skipif(MAKE_MISSING, reason=MAKE_REASON)
    def test_test_target_runs_pytest(self):
        plan = self._dry_run("test")
        assert plan.returncode == 0, plan.stderr
        assert "pytest" in plan.stdout

    @pytest.mark.skipif(MAKE_MISSING, reason=MAKE_REASON)
    def test_lint_target_runs_both_ci_gates(self):
        plan = self._dry_run("lint")
        assert plan.returncode == 0, plan.stderr
        assert "ruff check zyracrypt" in plan.stdout
        # CI gates black on the two public-facing modules only (ci.yml).
        assert "black --check" in plan.stdout
        assert "zyracrypt/simple.py" in plan.stdout
        assert "zyracrypt/cli.py" in plan.stdout

    @pytest.mark.skipif(MAKE_MISSING, reason=MAKE_REASON)
    def test_build_target_builds_sdist_and_wheel(self):
        plan = self._dry_run("build")
        assert plan.returncode == 0, plan.stderr
        assert "python -m build" in plan.stdout

    @pytest.mark.skipif(MAKE_MISSING, reason=MAKE_REASON)
    def test_check_target_combines_test_and_lint(self):
        plan = self._dry_run("check")
        assert plan.returncode == 0, plan.stderr
        assert "pytest" in plan.stdout
        assert "ruff check zyracrypt" in plan.stdout

    @pytest.mark.skipif(MAKE_MISSING, reason=MAKE_REASON)
    def test_unknown_target_fails(self):
        plan = self._dry_run("definitely-not-a-target")
        assert plan.returncode != 0
        assert "No rule to make target" in plan.stderr


class TestRunCipherBenchmark:
    """Direct tests of the benchmark helper (happy path + failure path)."""

    def test_returns_both_algorithms_with_positive_metrics(self):
        report = run_cipher_benchmark(size=1024, iterations=3)
        assert set(report["results"]) == {"AES-256-GCM", "ChaCha20-Poly1305"}
        assert report["buffer_bytes"] == 1024
        assert report["iterations"] == 3
        for metrics in report["results"].values():
            assert metrics["encrypt_ms"] > 0
            assert metrics["decrypt_ms"] > 0
            assert metrics["encrypt_mib_s"] > 0
            assert metrics["decrypt_mib_s"] > 0

    def test_rejects_non_positive_size(self):
        with pytest.raises(ValueError, match="size"):
            run_cipher_benchmark(size=0, iterations=1)
        with pytest.raises(ValueError, match="size"):
            run_cipher_benchmark(size=-5, iterations=1)

    def test_rejects_non_positive_iterations(self):
        with pytest.raises(ValueError, match="iterations"):
            run_cipher_benchmark(size=1, iterations=0)
        with pytest.raises(ValueError, match="iterations"):
            run_cipher_benchmark(size=1, iterations=-1)


class TestBenchmarkCommand:
    """CLI integration: happy paths and usage-error exit codes."""

    def test_human_readable_table(self, capsys):
        rc = main(["benchmark", "--size", "1024", "--iterations", "2"])
        out = capsys.readouterr().out
        assert rc == 0
        assert "AES-256-GCM" in out
        assert "ChaCha20-Poly1305" in out
        assert "MiB/s" in out

    def test_json_output_is_machine_readable(self, capsys):
        rc = main(["benchmark", "--size", "1024", "--iterations", "2", "--json"])
        payload = json.loads(capsys.readouterr().out)
        assert rc == 0
        assert set(payload["results"]) == {"AES-256-GCM", "ChaCha20-Poly1305"}
        assert payload["buffer_bytes"] == 1024
        assert payload["iterations"] == 2

    def test_zero_size_is_usage_error(self, capsys):
        rc = main(["benchmark", "--size", "0", "--iterations", "1"])
        err = capsys.readouterr().err
        assert rc == 2
        assert "--size" in err

    def test_negative_size_is_usage_error(self, capsys):
        rc = main(["benchmark", "--size", "-8", "--iterations", "1"])
        assert rc == 2
        assert "--size" in capsys.readouterr().err

    def test_zero_iterations_is_usage_error(self, capsys):
        rc = main(["benchmark", "--size", "1024", "--iterations", "0"])
        err = capsys.readouterr().err
        assert rc == 2
        assert "--iterations" in err

    def test_oversized_buffer_is_usage_error(self, capsys):
        rc = main(["benchmark", "--size", str(1 << 31), "--iterations", "1"])
        err = capsys.readouterr().err
        assert rc == 2
        assert "1 GiB" in err

    def test_oversized_iterations_is_usage_error(self, capsys):
        rc = main(["benchmark", "--size", "1024", "--iterations", "1000001"])
        err = capsys.readouterr().err
        assert rc == 2
        assert "1000000" in err
