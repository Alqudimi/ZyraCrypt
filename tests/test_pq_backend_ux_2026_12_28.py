"""Missing-PQ-backend UX round (2026-12-28 clean-venv user test).

A real user installing ``pip install zyracrypt`` (no extras) and running
``zyracrypt hybrid-keygen`` got a bare ``RuntimeError`` traceback because
no post-quantum backend was importable — the same raw crash for ``sign``
and ``verify``, and ``examples/hybrid_signing_persistence.py`` crashed
the same way. Fixes pinned here:

* every hybrid subcommand funnels engine construction through
  ``cli._build_hybrid_engine``, so without a backend each command exits 1
  with ONE actionable error line (keygen/sign: stderr, text or
  ``{"error": ...}`` JSON; verify: fail-closed ``{"valid": false,
  "error": ...}`` verdict on stdout in ``--json`` mode);
* the ``pqc`` extra now includes quantcrypt on Linux, so the documented
  ``pip install "zyracrypt[pqc]"`` path actually delivers a backend the
  hybrid engine can probe (the extra previously shipped only
  liboqs-python, which the engine never imports).

Backend absence is simulated by monkeypatching the module-level
availability flags the engine reads at init time, so the clean-error
paths are exercised even in an environment where a real backend IS
installed. Fixture documents are built through the real CLI while the
backend is still present, guarded like the sibling hybrid tests.
"""

from __future__ import annotations

import pytest
from test_cli_json_output_2026_12_27 import (
    _BACKEND_SKIP_REASON,
    _HYBRID_BACKEND_AVAILABLE,
    PWD,
    _make_keypair,
    parse_json,
    run_quiet,
)

from zyracrypt.advanced_features import hybrid_pqc_enhanced as hpe
from zyracrypt.advanced_features.hybrid_pqc_enhanced import HybridPQCEngine
from zyracrypt.cli import _PQ_BACKEND_HINT, _build_hybrid_engine, main

BACKEND_HINT = "no post-quantum backend available"


@pytest.fixture()
def workspace(tmp_path):
    """A fresh directory plus the paths the hybrid commands need.

    Local copy of the sibling module's fixture — importing fixtures across
    test modules turned out to be collection-order dependent under the
    full-suite run (pytest 9), so this module owns its own.
    """
    return {
        "dir": tmp_path,
        "file": tmp_path / "report.txt",
        "bundle": tmp_path / "signer.zck",
        "pub": tmp_path / "signer.zck.pub.json",
        "sig": tmp_path / "report.txt.sig.json",
    }


def _disable_backends(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make the engine believe no post-quantum library is importable."""
    monkeypatch.setattr(hpe, "QUANTCRYPT_AVAILABLE", False)
    monkeypatch.setattr(hpe, "PQCRYPTO_AVAILABLE", False)


@pytest.mark.usefixtures("workspace")
@pytest.mark.skipif(not _HYBRID_BACKEND_AVAILABLE, reason=_BACKEND_SKIP_REASON)
class TestMissingBackendCleanErrors:
    """Every hybrid subcommand must fail cleanly without a PQ backend."""

    def test_engine_still_raises_runtime_error(self, monkeypatch) -> None:
        """The engine itself keeps its fail-closed RuntimeError."""
        _disable_backends(monkeypatch)
        with pytest.raises(RuntimeError, match="No post-quantum cryptography"):
            HybridPQCEngine(security_level=128)

    def test_helper_returns_none_silently(self, monkeypatch, capsys) -> None:
        """_build_hybrid_engine reports nothing; the caller owns the channel."""
        _disable_backends(monkeypatch)
        assert _build_hybrid_engine(128) is None
        assert _build_hybrid_engine(256) is None
        captured = capsys.readouterr()
        assert captured.out == "" and captured.err == ""

    def test_hybrid_keygen_clean_error_no_traceback(self, workspace, capsys, monkeypatch) -> None:
        """Text mode: one actionable error line on stderr, exit 1, no files."""
        _disable_backends(monkeypatch)
        rc = main(
            [
                "hybrid-keygen",
                "--level",
                "128",
                "--bundle",
                str(workspace["bundle"]),
                "-p",
                "pw",
            ]
        )
        assert rc == 1
        err = capsys.readouterr().err
        assert BACKEND_HINT in err
        assert "zyracrypt[pqc]" in err
        assert "quantcrypt" in err
        assert "Traceback" not in err
        assert not workspace["bundle"].exists()
        assert not workspace["pub"].exists()

    def test_hybrid_keygen_json_error_object(self, workspace, capsys, monkeypatch) -> None:
        """--json mode: a single {"error": ...} object on stderr, exit 1."""
        _disable_backends(monkeypatch)
        rc = main(
            [
                "hybrid-keygen",
                "--level",
                "128",
                "--bundle",
                str(workspace["bundle"]),
                "-p",
                "pw",
                "--json",
            ]
        )
        assert rc == 1
        captured = capsys.readouterr()
        assert captured.out == ""
        payload = parse_json(captured.err)
        assert BACKEND_HINT in payload["error"]

    def test_sign_clean_error_with_real_bundle(self, workspace, capsys, monkeypatch) -> None:
        """sign: engine construction happens after the bundle loads."""
        _make_keypair(workspace)
        rc_sig, _, err_sig = run_quiet(
            "sign", str(workspace["file"]), "--bundle", str(workspace["bundle"]), "-p", PWD
        )
        assert rc_sig == 0, err_sig  # backend still present: signing works

        _disable_backends(monkeypatch)
        payload2 = workspace["dir"] / "second.txt"
        payload2.write_bytes(b"sign me too")
        rc = main(
            ["sign", str(payload2), "--bundle", str(workspace["bundle"]), "-p", PWD]
        )
        assert rc == 1
        err = capsys.readouterr().err
        assert BACKEND_HINT in err
        assert "Traceback" not in err
        assert not (workspace["dir"] / "second.txt.sig.json").exists()

    def test_sign_json_error_with_real_bundle(self, workspace, capsys, monkeypatch) -> None:
        """Sign --json: {"error": ...} on stderr, exit 1, nothing on stdout."""
        _make_keypair(workspace)
        _disable_backends(monkeypatch)
        rc = main(
            [
                "sign",
                str(workspace["file"]),
                "--bundle",
                str(workspace["bundle"]),
                "-p",
                PWD,
                "--json",
            ]
        )
        assert rc == 1
        captured = capsys.readouterr()
        assert captured.out == ""
        payload = parse_json(captured.err)
        assert BACKEND_HINT in payload["error"]

    def test_verify_text_error_with_real_documents(self, workspace, capsys, monkeypatch) -> None:
        """verify: engine construction after the documents load, exit 1."""
        _make_keypair(workspace)
        rc_sig, _, err_sig = run_quiet(
            "sign", str(workspace["file"]), "--bundle", str(workspace["bundle"]), "-p", PWD
        )
        assert rc_sig == 0, err_sig

        _disable_backends(monkeypatch)
        rc = main(["verify", str(workspace["file"]), "--public", str(workspace["pub"])])
        assert rc == 1
        err = capsys.readouterr().err
        assert BACKEND_HINT in err
        assert "Traceback" not in err

    def test_verify_json_verdict_on_missing_backend(self, workspace, capsys, monkeypatch) -> None:
        """Verify --json: fail-closed {"valid": false, "error": ...} verdict."""
        _make_keypair(workspace)
        rc_sig, _, err_sig = run_quiet(
            "sign", str(workspace["file"]), "--bundle", str(workspace["bundle"]), "-p", PWD
        )
        assert rc_sig == 0, err_sig

        _disable_backends(monkeypatch)
        rc = main(
            ["verify", str(workspace["file"]), "--public", str(workspace["pub"]), "--json"]
        )
        assert rc == 1
        out = capsys.readouterr().out
        verdict = parse_json(out)
        assert verdict["valid"] is False
        assert BACKEND_HINT in verdict["error"]
        assert verdict["file"] == str(workspace["file"])

    def test_hint_names_the_documented_extra(self) -> None:
        """The hint tells the user the documented install path."""
        assert 'pip install "zyracrypt[pqc]"' in _PQ_BACKEND_HINT


class TestBackendPresentPathUnchanged:
    """With a backend installed the helper is transparent (guard-guarded)."""

    @pytest.mark.skipif(not _HYBRID_BACKEND_AVAILABLE, reason=_BACKEND_SKIP_REASON)
    def test_helper_returns_working_engine(self) -> None:
        """_build_hybrid_engine returns a usable engine when a backend exists."""
        engine = _build_hybrid_engine(128)
        assert engine is not None
        info = engine.get_algorithm_info()
        assert info["pq_algorithm"]
