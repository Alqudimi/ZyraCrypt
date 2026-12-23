"""Tests for the ``--password-stdin`` CLI option.

Covers the happy paths (line-terminated, EOF-terminated, CRLF-terminated
and multi-line stdin; text and file round trips) and the failure paths
(mutual exclusion with ``-p``, closed stdin, empty first line, wrong
password), both in-process with a stubbed stdin and end-to-end through
real subprocess pipes.
"""

import io
import os
import subprocess
import sys

import pytest

from zyracrypt.cli import main

PWD = "stdin-pipe-password"


def run_with_stdin(capsys, monkeypatch, stdin_data: str, *argv):
    """Run the CLI with ``stdin_data`` as the process stdin."""
    monkeypatch.setattr(sys, "stdin", io.StringIO(stdin_data))
    rc = main(list(argv))
    out = capsys.readouterr()
    return rc, out.out.strip(), out.err.strip()


class TestPasswordStdinHappy:
    def test_text_round_trip_newline_terminated(self, capsys, monkeypatch):
        rc, blob, _ = run_with_stdin(
            capsys, monkeypatch, PWD + "\n", "encrypt-text", "piped secret", "--password-stdin"
        )
        assert rc == 0
        assert blob

        rc, plain, _ = run_with_stdin(
            capsys, monkeypatch, PWD + "\n", "decrypt-text", blob, "--password-stdin"
        )
        assert rc == 0
        assert plain == "piped secret"

    def test_eof_terminated_line_without_newline(self, capsys, monkeypatch):
        rc, blob, _ = run_with_stdin(
            capsys, monkeypatch, PWD, "encrypt-text", "no newline", "--password-stdin"
        )
        assert rc == 0

        rc, plain, _ = run_with_stdin(
            capsys, monkeypatch, PWD, "decrypt-text", blob, "--password-stdin"
        )
        assert rc == 0
        assert plain == "no newline"

    def test_crlf_line_ending_stripped(self, capsys, monkeypatch):
        rc, blob, _ = run_with_stdin(
            capsys, monkeypatch, PWD + "\r\n", "encrypt-text", "windows pipe", "--password-stdin"
        )
        assert rc == 0

        rc, plain, _ = run_with_stdin(
            capsys, monkeypatch, PWD + "\r\n", "decrypt-text", blob, "--password-stdin"
        )
        assert rc == 0
        assert plain == "windows pipe"

    def test_only_first_line_consumed(self, capsys, monkeypatch):
        rc, blob, _ = run_with_stdin(
            capsys,
            monkeypatch,
            PWD + "\nthis line is ignored\n",
            "encrypt-text",
            "first line wins",
            "--password-stdin",
        )
        assert rc == 0

        rc, plain, _ = run_with_stdin(
            capsys, monkeypatch, PWD + "\nunrelated\n", "decrypt-text", blob, "--password-stdin"
        )
        assert rc == 0
        assert plain == "first line wins"

    def test_password_with_spaces_and_unicode(self, capsys, monkeypatch):
        fancy = "مرحبا spaced pass-✓"
        rc, blob, _ = run_with_stdin(
            capsys, monkeypatch, fancy + "\n", "encrypt-text", "unicode pw", "--password-stdin"
        )
        assert rc == 0

        rc, plain, _ = run_with_stdin(
            capsys, monkeypatch, fancy + "\n", "decrypt-text", blob, "--password-stdin"
        )
        assert rc == 0
        assert plain == "unicode pw"

    def test_file_round_trip(self, capsys, monkeypatch, tmp_path):
        src = tmp_path / "doc.txt"
        src.write_text("stdin file content")

        rc, out, _ = run_with_stdin(
            capsys, monkeypatch, PWD + "\n", "encrypt", str(src), "--password-stdin"
        )
        assert rc == 0
        enc = tmp_path / "doc.txt.zc"
        assert enc.exists()

        rc, out, _ = run_with_stdin(
            capsys, monkeypatch, PWD + "\n", "decrypt", str(enc), "--password-stdin"
        )
        assert rc == 0
        assert src.read_text() == "stdin file content"


class TestPasswordStdinFailure:
    def test_mutually_exclusive_with_p_flag(self, capsys, monkeypatch):
        monkeypatch.setattr(sys, "stdin", io.StringIO(PWD + "\n"))
        with pytest.raises(SystemExit) as exc:
            main(["encrypt-text", "x", "-p", "explicit", "--password-stdin"])
        assert exc.value.code == 2
        err = capsys.readouterr().err
        assert "mutually exclusive" in err

    def test_closed_stdin_is_usage_error(self, capsys, monkeypatch):
        monkeypatch.setattr(sys, "stdin", io.StringIO(""))
        with pytest.raises(SystemExit) as exc:
            main(["encrypt-text", "x", "--password-stdin"])
        assert exc.value.code == 2
        err = capsys.readouterr().err
        assert "no input" in err

    def test_empty_first_line_is_usage_error(self, capsys, monkeypatch):
        monkeypatch.setattr(sys, "stdin", io.StringIO("\n"))
        with pytest.raises(SystemExit) as exc:
            main(["encrypt-text", "x", "--password-stdin"])
        assert exc.value.code == 2
        err = capsys.readouterr().err
        assert "empty password" in err

    def test_wrong_password_via_stdin_is_operational_error(self, capsys, monkeypatch):
        _, blob, _ = run_with_stdin(
            capsys, monkeypatch, PWD + "\n", "encrypt-text", "wrong pw test", "--password-stdin"
        )
        rc, _, err = run_with_stdin(
            capsys, monkeypatch, "not-the-password\n", "decrypt-text", blob, "--password-stdin"
        )
        assert rc == 1
        assert "wrong password" in err.lower()


class TestPasswordStdinSubprocess:
    """End-to-end checks through real process pipes."""

    @pytest.fixture()
    def cli(self):
        import zyracrypt

        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(zyracrypt.__file__)))
        env = dict(os.environ, PYTHONPATH=repo_root)
        return [sys.executable, "-m", "zyracrypt.cli"], env

    def test_pipe_round_trip(self, cli):
        argv, env = cli
        enc = subprocess.run(
            argv + ["encrypt-text", "real pipe", "--password-stdin"],
            input=PWD + "\n",
            capture_output=True,
            text=True,
            env=env,
        )
        assert enc.returncode == 0
        dec = subprocess.run(
            argv + ["decrypt-text", enc.stdout.strip(), "--password-stdin"],
            input=PWD + "\n",
            capture_output=True,
            text=True,
            env=env,
        )
        assert dec.returncode == 0
        assert dec.stdout == "real pipe\n"

    def test_mutual_exclusion_exits_2(self, cli):
        argv, env = cli
        proc = subprocess.run(
            argv + ["encrypt-text", "x", "-p", "pw", "--password-stdin"],
            input=PWD + "\n",
            capture_output=True,
            text=True,
            env=env,
        )
        assert proc.returncode == 2
        assert "mutually exclusive" in proc.stderr

    def test_empty_stdin_exits_2(self, cli):
        argv, env = cli
        proc = subprocess.run(
            argv + ["encrypt-text", "x", "--password-stdin"],
            input="",
            capture_output=True,
            text=True,
            env=env,
        )
        assert proc.returncode == 2
        assert "no input" in proc.stderr
