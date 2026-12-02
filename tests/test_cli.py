"""Tests for the zyracrypt command-line interface."""

import base64

import pytest

from zyracrypt import SimpleCrypt
from zyracrypt.cli import main

PWD = "correct-horse-battery-staple"


def run(capsys, *argv):
    rc = main(list(argv))
    out = capsys.readouterr()
    return rc, out.out.strip(), out.err.strip()


class TestCommands:
    def test_version_command(self, capsys):
        from zyracrypt import __version__
        rc, out, _ = run(capsys, "version")
        assert rc == 0
        assert out == __version__

    def test_info_command(self, capsys):
        rc, out, _ = run(capsys, "info")
        assert rc == 0
        assert "ZyraCrypt" in out
        assert "AES-256-GCM" in out

    def test_keygen_default_hex(self, capsys):
        rc, out, _ = run(capsys, "keygen")
        assert rc == 0
        assert len(bytes.fromhex(out)) == 32  # valid hex, 32 bytes

    def test_keygen_base64(self, capsys):
        rc, out, _ = run(capsys, "keygen", "--bytes", "16", "--base64")
        assert rc == 0
        assert len(base64.b64decode(out)) == 16

    def test_generate_password(self, capsys):
        rc, out, _ = run(capsys, "generate-password", "--length", "32")
        assert rc == 0
        assert len(out) == 32

    def test_hash_command(self, capsys, tmp_path):
        import hashlib
        f = tmp_path / "data.bin"
        f.write_bytes(b"hello world")
        rc, out, _ = run(capsys, "hash", str(f))
        assert rc == 0
        assert out.startswith(hashlib.sha256(b"hello world").hexdigest())

    def test_hash_missing_file(self, capsys, tmp_path):
        rc, out, err = run(capsys, "hash", str(tmp_path / "nope.bin"))
        assert rc != 0
        assert "no such file" in err.lower()


class TestTextCrypto:
    def test_encrypt_text_then_decrypt_text(self, capsys):
        rc, blob, _ = run(capsys, "encrypt-text", "Hello CLI", "-p", PWD)
        assert rc == 0
        assert blob  # base64 armored

        rc, plain, _ = run(capsys, "decrypt-text", blob, "-p", PWD)
        assert rc == 0
        assert plain == "Hello CLI"

    def test_decrypt_text_wrong_password_fails(self, capsys):
        _, blob, _ = run(capsys, "encrypt-text", "secret", "-p", PWD)
        rc, out, err = run(capsys, "decrypt-text", blob, "-p", "wrong-pass-123")
        assert rc == 1
        assert "wrong password" in err.lower()

    def test_decrypt_garbage_fails(self, capsys):
        rc, out, err = run(capsys, "decrypt-text", "AAAA????", "-p", PWD)
        assert rc == 1


class TestFileCrypto:
    def test_encrypt_decrypt_file(self, capsys, tmp_path):
        src = tmp_path / "doc.txt"
        src.write_text("file content")

        rc, out, _ = run(capsys, "encrypt", str(src), "-p", PWD)
        assert rc == 0
        assert out.endswith(".zc")
        enc = tmp_path / "doc.txt.zc"
        assert enc.exists()

        rc, out, _ = run(capsys, "decrypt", str(enc), "-p", PWD)
        assert rc == 0
        dec = tmp_path / "doc.txt"
        assert dec.read_text() == "file content"

    def test_encrypt_missing_file_fails(self, capsys, tmp_path):
        rc, out, err = run(capsys, "encrypt", str(tmp_path / "nope"), "-p", PWD)
        assert rc == 1
        assert "no such file" in err.lower()

    def test_decrypt_wrong_password_fails(self, capsys, tmp_path):
        src = tmp_path / "s.txt"
        src.write_text("hidden")
        run(capsys, "encrypt", str(src), "-p", PWD)
        rc, out, err = run(capsys, "decrypt", str(src) + ".zc", "-p", "bad-password-9")
        assert rc == 1


class TestParser:
    def test_no_command_exits_with_usage_error(self, capsys):
        with pytest.raises(SystemExit) as exc:
            main([])
        assert exc.value.code == 2

    def test_unknown_command(self, capsys):
        with pytest.raises(SystemExit):
            main(["bogus-command"])

    def test_flag_version(self, capsys):
        from zyracrypt import __version__
        with pytest.raises(SystemExit) as exc:
            main(["--version"])
        assert exc.value.code == 0
        assert __version__ in capsys.readouterr().out
