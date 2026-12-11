"""Coverage round 3 (quality session 2026-12-12): failure paths left uncovered.

Fills the last uncovered branches of ``zyracrypt.simple`` and
``zyracrypt.cli`` — input-validation TypeErrors, the interactive password
prompt, KeyboardInterrupt/ValueError handlers of ``main``, and the
defensive hash-algorithm check. The benchmark round-trip guard and the
import-time ``ADVANCED_FEATURES_AVAILABLE`` fallbacks stay uncovered by
design (they are unreachable without corrupting module state).
"""

import getpass

import pytest

from zyracrypt import SimpleCrypt
from zyracrypt.cli import _cmd_hash, main
from zyracrypt.simple import CorruptedDataError

PWD = "quality-round-passphrase"


class TestSimpleCryptValidationPaths:
    """Constructor and container validation branches (TypeError/ValueError)."""

    def test_constructor_rejects_non_string_password(self):
        with pytest.raises(TypeError, match="password must be str or bytes"):
            SimpleCrypt(12345)  # type: ignore[arg-type]

    def test_constructor_rejects_empty_password(self):
        with pytest.raises(ValueError, match="must not be empty"):
            SimpleCrypt("")

    def test_encrypt_bytes_rejects_non_bytes(self, capsys=None):
        crypt = SimpleCrypt(PWD)
        with pytest.raises(TypeError, match="data must be bytes"):
            crypt.encrypt_bytes("not bytes")  # type: ignore[arg-type]

    def test_decrypt_bytes_rejects_non_bytes(self):
        crypt = SimpleCrypt(PWD)
        with pytest.raises(TypeError, match="blob must be bytes"):
            crypt.decrypt_bytes("not bytes")  # type: ignore[arg-type]

    def test_decrypt_bytes_rejects_unknown_version(self):
        crypt = SimpleCrypt(PWD)
        blob = crypt.encrypt_bytes(b"payload")
        corrupted = blob[:3] + b"\x09" + blob[4:]  # valid magic, bogus version byte
        with pytest.raises(CorruptedDataError, match="Unsupported container version"):
            crypt.decrypt_bytes(corrupted)

    def test_decrypt_file_missing_file(self, tmp_path):
        crypt = SimpleCrypt(PWD)
        with pytest.raises(FileNotFoundError, match="No such file"):
            crypt.decrypt_file(str(tmp_path / "absent.zc"))


class TestCliInteractiveAndErrorPaths:
    """Interactive prompt, defensive hash check, and main()'s handlers."""

    def test_omit_password_prompts_interactively(self, monkeypatch, capsys):
        monkeypatch.setattr(getpass, "getpass", lambda *a, **kw: "prompted-pw-123")
        rc = main(["encrypt-text", "hello prompt"])
        out = capsys.readouterr().out
        assert rc == 0
        assert out.startswith("WkMx")  # ZC1 base64 armor

    def test_empty_prompted_password_exits(self, monkeypatch, capsys):
        monkeypatch.setattr(getpass, "getpass", lambda *a, **kw: "")
        with pytest.raises(SystemExit, match="empty password"):
            main(["encrypt-text", "hello prompt"])

    def test_keyboard_interrupt_is_caught(self, monkeypatch, capsys):
        import zyracrypt.cli as cli

        def raise_interrupt(_args):
            raise KeyboardInterrupt

        monkeypatch.setattr(cli, "_cmd_info", raise_interrupt)
        rc = main(["info"])
        err = capsys.readouterr().err
        assert rc == 1
        assert "Cancelled" in err

    def test_negative_keygen_bytes_hits_valueerror_handler(self, capsys):
        rc = main(["keygen", "--bytes", "-1"])
        err = capsys.readouterr().err
        assert rc == 1
        assert err.startswith("Error:")

    def test_defensive_hash_algo_check(self, tmp_path, capsys):
        """_cmd_hash guards against non-argparse callers with a bad algo."""
        data = tmp_path / "f.bin"
        data.write_bytes(b"x")

        class Namespace:
            algo = "rot13"  # not in _HASH_ALGOS
            file = str(data)

        rc = _cmd_hash(Namespace())
        err = capsys.readouterr().err
        assert rc == 2
        assert "unsupported hash algorithm" in err
