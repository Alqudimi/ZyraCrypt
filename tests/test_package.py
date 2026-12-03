"""Package-level integrity tests: import works after pip install, metadata,
and the EncryptionFramework bug fixes."""

import subprocess
import sys

import zyracrypt


class TestPackage:
    def test_version(self):
        assert zyracrypt.__version__ == "2.1.0"
        assert zyracrypt.get_version() == "2.1.0"

    def test_author_identity(self):
        assert zyracrypt.__author__ == "Abdulaziz Mohammed Alqudimi"
        assert zyracrypt.__author_email__ == "abodx1234freey@gmail.com"

    def test_public_api_importable(self):
        for name in zyracrypt.__all__:
            assert hasattr(zyracrypt, name), f"missing export: {name}"

    def test_documented_errors_importable_from_top_level(self):
        """Regression: SimpleCrypt's documented exceptions must be importable
        directly from `zyracrypt` (not only from `zyracrypt.simple`)."""
        from zyracrypt import CorruptedDataError, WrongPasswordError

        assert issubclass(WrongPasswordError, Exception)
        assert issubclass(CorruptedDataError, Exception)

    def test_no_namespace_pollution(self):
        """After the 2.1.0 restructure, the six subpackages must live under
        zyracrypt.* and not leak as top-level modules."""
        import sys
        for leaked in (
            "core_cryptography",
            "key_management",
            "advanced_features",
            "data_protection",
            "specialized_security",
            "post_quantum_cryptography",
        ):
            assert leaked not in sys.modules, f"namespace pollution: {leaked}"

    def test_pure_install_import(self):
        """`import zyracrypt` must succeed from a *clean* directory (no
        cwd shadowing) - this is what pip users get."""
        code = "import zyracrypt; print(zyracrypt.__version__)"
        out = subprocess.run(
            [sys.executable, "-c", code],
            cwd="/", capture_output=True, text=True,
        )
        assert out.returncode == 0, out.stderr
        assert out.stdout.strip() == "2.1.0"


class TestFrameworkFixes:
    def test_custom_algorithm_registration_and_removal(self):
        from zyracrypt import EncryptionFramework

        fw = EncryptionFramework()

        def enc(key, pt):
            return b"iv", pt, b"tag"

        def dec(key, iv, ct, tag):
            return ct

        fw.add_custom_symmetric_algorithm("TOY-1", enc, dec)
        assert fw.list_custom_algorithms() == ["TOY-1"]
        fw.remove_custom_algorithm("TOY-1")
        assert fw.list_custom_algorithms() == []

    def test_custom_algorithm_requires_both_directions(self):
        from zyracrypt import EncryptionFramework
        fw = EncryptionFramework()
        with __import__("pytest").raises(TypeError):
            fw.add_custom_symmetric_algorithm("TOY-2", lambda k, p: None, "not-callable")

    def test_cannot_override_builtin(self):
        from zyracrypt import EncryptionFramework
        fw = EncryptionFramework()
        with __import__("pytest").raises(ValueError):
            fw.add_custom_symmetric_algorithm("AES-GCM", lambda k, p: None, lambda k, i, c, t: None)

    def test_framework_roundtrip_aes_gcm(self):
        from zyracrypt import EncryptionFramework
        fw = EncryptionFramework()
        key = b"K" * 32
        data = b"framework data"
        algo, iv, ct, tag = fw.encrypt(data, key, "AES-GCM")
        assert fw.decrypt(algo, key, iv, ct, tag) == data

    def test_framework_roundtrip_chacha20(self):
        from zyracrypt import EncryptionFramework
        fw = EncryptionFramework()
        key = b"C" * 32
        data = b"chacha data"
        algo, nonce, ct, _tag = fw.encrypt(data, key, "ChaCha20")
        assert fw.decrypt(algo, key, nonce, ct, b"") == data
