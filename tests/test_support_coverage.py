"""
Test suite for ZyraCrypt key management, data protection and PQC
coverage gaps (secure key store, KDFs, key exchange, serialization,
obfuscation, compression and the PQC placeholder unit).
"""
import json
import pytest
import xml.etree.ElementTree as ET

from key_management.key_generator import KeyGenerator
from key_management.secure_key_store import SecureKeyStore
from key_management.key_manager import KeyManager
from key_management.key_exchange import KeyExchange
from data_protection.data_type_manager import DataTypeManager
from data_protection.data_protection_manager import DataProtectionManager
from data_protection.data_obfuscation_unit import DataObfuscationUnit
from data_protection.compression_unit import CompressionUnit
from data_protection.secure_memory_handling import SecureMemoryHandling
from post_quantum_cryptography.post_quantum_cryptography_unit import (
    PostQuantumCryptographyUnit,
)


@pytest.fixture
def tmp_store(tmp_path):
    return str(tmp_path / "key_store.json")


class TestKeyGenerator:
    def setup_method(self):
        self.gen = KeyGenerator()

    def test_generate_valid_bit_strengths(self):
        for bits, length in ((128, 16), (192, 24), (256, 32)):
            key = self.gen.generate_symmetric_key(bits)
            assert len(key) == length

    def test_generate_invalid_bit_strength(self):
        with pytest.raises(ValueError, match="Bit strength must be 128"):
            self.gen.generate_symmetric_key(512)
        with pytest.raises(ValueError, match="Bit strength must be 128"):
            self.gen.generate_symmetric_key(64)

    def test_derive_key_pbkdf2(self):
        key = self.gen.derive_key_pbkdf2(b"password", b"\x00" * 16)
        assert len(key) == 32
        # Custom length and iterations are honored
        short = self.gen.derive_key_pbkdf2(b"password", b"\x00" * 16, length=16)
        assert len(short) == 16

    def test_derive_key_argon2(self):
        key = self.gen.derive_key_argon2(b"password", b"\x00" * 16)
        assert len(key) == 32

    def test_derive_key_scrypt(self):
        key = self.gen.derive_key_scrypt(b"password", b"\x00" * 16)
        assert len(key) == 32

    def test_generate_quantum_resistant_key_types(self):
        assert len(self.gen.generate_quantum_resistant_key("lattice")) == 64
        assert len(self.gen.generate_quantum_resistant_key("code")) == 128
        assert len(self.gen.generate_quantum_resistant_key("hash")) == 32

    def test_generate_quantum_resistant_key_invalid_type(self):
        with pytest.raises(ValueError, match="Invalid quantum-resistant"):
            self.gen.generate_quantum_resistant_key("rsa")


class TestSecureKeyStore:
    def test_store_and_retrieve(self, tmp_store):
        store = SecureKeyStore(tmp_store)
        store.store_key("k1", b"\x01" * 32)
        assert store.get_key("k1") == b"\x01" * 32

    def test_get_missing_key(self, tmp_store):
        store = SecureKeyStore(tmp_store)
        with pytest.raises(ValueError, match="not found"):
            store.get_key("missing")

    def test_store_with_expiration(self, tmp_store):
        store = SecureKeyStore(tmp_store)
        store.store_key("k1", b"\x02" * 32, expiration_days=7)
        assert store.get_key("k1") == b"\x02" * 32
        with open(tmp_store) as f:
            payload = json.load(f)
        assert payload["k1"]["expiration_date"] is not None

    def test_expired_key_raises(self, tmp_store, monkeypatch):
        store = SecureKeyStore(tmp_store)
        store.store_key("k1", b"\x03" * 32, expiration_days=1)

        class FakeDatetime:
            @staticmethod
            def now():
                from datetime import datetime, timedelta
                return datetime.now() + timedelta(days=2)

            @staticmethod
            def fromisoformat(value):
                from datetime import datetime
                return datetime.fromisoformat(value)

        monkeypatch.setattr("key_management.secure_key_store.datetime", FakeDatetime)
        with pytest.raises(ValueError, match="expired"):
            store.get_key("k1")

    def test_delete_key(self, tmp_store):
        store = SecureKeyStore(tmp_store)
        store.store_key("k1", b"\x04" * 32)
        store.delete_key("k1")
        with pytest.raises(ValueError, match="not found"):
            store.get_key("k1")

    def test_delete_missing_key(self, tmp_store):
        store = SecureKeyStore(tmp_store)
        with pytest.raises(ValueError, match="not found"):
            store.delete_key("missing")

    def test_list_keys(self, tmp_store):
        store = SecureKeyStore(tmp_store)
        store.store_key("a", b"\x01" * 32)
        store.store_key("b", b"\x02" * 32)
        listing = store.list_keys()
        assert set(listing) == {"a", "b"}
        assert "key_material" not in listing["a"]

    def test_persistence_across_instances(self, tmp_store):
        SecureKeyStore(tmp_store).store_key("k1", b"\x05" * 32)
        reloaded = SecureKeyStore(tmp_store)
        assert reloaded.get_key("k1") == b"\x05" * 32

    def test_load_keys_from_nonexistent_path(self, tmp_path):
        store = SecureKeyStore(str(tmp_path / "missing" / "store.json"))
        assert store.keys == {}


class TestKeyManager:
    def test_generate_and_store_and_retrieve(self, tmp_store):
        km = KeyManager(tmp_store)
        key = km.generate_and_store_symmetric_key("k1", 256, expiration_days=7)
        assert len(key) == 32
        assert km.get_symmetric_key("k1") == key

    def test_delete_key(self, tmp_store):
        km = KeyManager(tmp_store)
        km.generate_and_store_symmetric_key("k1", 128)
        km.delete_key("k1")
        with pytest.raises(ValueError):
            km.get_symmetric_key("k1")

    def test_derive_key_from_password_all_kdfs(self, tmp_store):
        km = KeyManager(tmp_store)
        salt = b"\x00" * 16
        for kdf_type in ("PBKDF2", "Argon2", "scrypt"):
            derived = km.derive_key_from_password("password", salt, kdf_type)
            assert len(derived) == 32
        with pytest.raises(ValueError, match="Unsupported KDF type"):
            km.derive_key_from_password("password", salt, "UNKNOWN")

    def test_ecdh_flow(self, tmp_store):
        km = KeyManager(tmp_store)
        priv_a, pub_a = km.generate_ecdh_key_pair()
        priv_b, pub_b = km.generate_ecdh_key_pair()
        secret_a = km.derive_shared_secret_ecdh(priv_a, pub_b)
        secret_b = km.derive_shared_secret_ecdh(priv_b, pub_a)
        assert secret_a == secret_b

    def test_dh_flow(self, tmp_store):
        km = KeyManager(tmp_store)
        params = km.generate_dh_parameters(prime_length=1024)
        priv_a, pub_a = km.generate_dh_key_pair(params)
        priv_b, pub_b = km.generate_dh_key_pair(params)
        secret_a = km.derive_shared_secret_dh(priv_a, pub_b)
        secret_b = km.derive_shared_secret_dh(priv_b, pub_a)
        assert secret_a == secret_b

    def test_pqc_key_pair_and_qkd(self, tmp_store):
        km = KeyManager(tmp_store)
        pub, priv = km.generate_pqc_key_pair("Kyber512")
        assert isinstance(pub, bytes)
        assert len(km.simulate_qkd(64)) == 64


class TestKeyExchange:
    def setup_method(self):
        self.ke = KeyExchange()

    def test_ecdh_key_pair(self):
        priv, pub = self.ke.generate_ecdh_key_pair()
        assert pub.key_size == 256

    def test_ecdh_shared_secret(self):
        priv_a, pub_a = self.ke.generate_ecdh_key_pair()
        priv_b, pub_b = self.ke.generate_ecdh_key_pair()
        sa = self.ke.derive_shared_secret_ecdh(priv_a, pub_b)
        sb = self.ke.derive_shared_secret_ecdh(priv_b, pub_a)
        assert sa == sb
        assert len(sa) == 32

    def test_ecdh_custom_length(self):
        priv_a, pub_a = self.ke.generate_ecdh_key_pair()
        priv_b, pub_b = self.ke.generate_ecdh_key_pair()
        assert len(self.ke.derive_shared_secret_ecdh(priv_a, pub_b, length=16)) == 16

    def test_dh_flow(self):
        params = self.ke.generate_dh_parameters(prime_length=1024)
        priv_a, pub_a = self.ke.generate_dh_key_pair(params)
        priv_b, pub_b = self.ke.generate_dh_key_pair(params)
        sa = self.ke.derive_shared_secret_dh(priv_a, pub_b)
        sb = self.ke.derive_shared_secret_dh(priv_b, pub_a)
        assert sa == sb
        assert len(sa) == 32


class TestDataTypeManager:
    def setup_method(self):
        self.mgr = DataTypeManager()

    def test_serialize_all_types(self):
        assert self.mgr.serialize("text") == b"text"
        assert self.mgr.serialize(b"raw") == b"raw"
        assert self.mgr.serialize({"a": 1}) == b'{"a": 1}'
        elem = ET.fromstring("<root><a>1</a></root>")
        assert self.mgr.serialize(elem).startswith(b"<root>")

    def test_serialize_unsupported_type(self):
        with pytest.raises(TypeError, match="Unsupported data type"):
            self.mgr.serialize(42)

    def test_deserialize_all_types(self):
        assert self.mgr.deserialize(b"hello", "str") == "hello"
        assert self.mgr.deserialize(b"raw", "bytes") == b"raw"
        assert self.mgr.deserialize(b'{"x": 1}', "dict") == {"x": 1}
        xml = self.mgr.deserialize(b"<r/>", "xml")
        assert xml.tag == "r"

    def test_deserialize_unsupported_type(self):
        with pytest.raises(ValueError, match="Unsupported original_type"):
            self.mgr.deserialize(b"x", "int")

    def test_get_type_name_all_types(self):
        assert self.mgr.get_type_name("s") == "str"
        assert self.mgr.get_type_name(b"x") == "bytes"
        assert self.mgr.get_type_name({}) == "dict"
        assert self.mgr.get_type_name(ET.Element("e")) == "xml"
        with pytest.raises(TypeError):
            self.mgr.get_type_name([1, 2, 3])

    def test_detect_data_type_json_and_xml(self):
        assert self.mgr.detect_data_type(b'{"key": "value"}') == "JSON"
        assert self.mgr.detect_data_type(b"<root/>") == "XML"

    def test_detect_data_type_text_and_binary(self):
        assert self.mgr.detect_data_type(b"plain readable text content") == "TEXT"
        binary = bytes(range(256)) * 4
        assert self.mgr.detect_data_type(binary) == "BINARY"

    def test_detect_data_type_empty(self):
        assert self.mgr.detect_data_type(b"") == "BINARY"

    def test_serialize_deserialize_round_trip(self):
        original = {"users": [{"name": "alq"}]}
        data = self.mgr.serialize(original)
        assert self.mgr.deserialize(data, "dict") == original


class TestDataProtectionManager:
    def setup_method(self):
        self.mgr = DataProtectionManager()

    def test_prepare_and_restore_string(self):
        data, typ = self.mgr.prepare_data_for_encryption("hello")
        assert typ == "str"
        assert self.mgr.restore_data_after_decryption(data, typ) == "hello"

    def test_prepare_and_restore_dict(self):
        payload = {"k": "v"}
        data, typ = self.mgr.prepare_data_for_encryption(payload)
        assert typ == "dict"
        assert self.mgr.restore_data_after_decryption(data, typ) == payload

    def test_prepare_and_restore_bytes(self):
        payload = b"raw bytes payload"
        data, typ = self.mgr.prepare_data_for_encryption(payload)
        assert typ == "bytes"
        assert self.mgr.restore_data_after_decryption(data, typ) == payload

    def test_with_obfuscation_round_trip(self):
        data, typ = self.mgr.prepare_data_for_encryption(
            {"a": 1}, obfuscation_key=b"secret-key"
        )
        restored = self.mgr.restore_data_after_decryption(
            data, typ, obfuscation_key=b"secret-key"
        )
        assert restored == {"a": 1}

    def test_obfuscation_key_empty_raises(self):
        with pytest.raises(ValueError, match="XOR key cannot be empty"):
            obf = DataObfuscationUnit()
            obf.obfuscate_data(b"x", key=b"")

    def test_zeroize_sensitive_data(self):
        buffer = bytearray(b"sensitive")
        self.mgr.zeroize_sensitive_data(buffer)
        assert buffer == bytearray(len(b"sensitive"))

    def test_make_and_unsecure_data(self):
        secure = self.mgr.make_data_secure(b"secret")
        assert isinstance(secure, bytearray)
        assert self.mgr.unsecure_data(secure) == b"secret"


class TestObfuscationCompressionMemory:
    def test_obfuscation_round_trip(self):
        obf = DataObfuscationUnit()
        obfuscated = obf.obfuscate_data(b"data", key=b"key")
        assert obfuscated != b"data"
        assert obf.deobfuscate_data(obfuscated, key=b"key") == b"data"

    def test_obfuscation_empty_key_raises(self):
        obf = DataObfuscationUnit()
        with pytest.raises(ValueError, match="XOR key cannot be empty"):
            obf.obfuscate_data(b"data", key=b"")

    def test_obfuscation_default_key(self):
        obf = DataObfuscationUnit()
        assert obf.deobfuscate_data(obf.obfuscate_data(b"x")) == b"x"

    def test_compression_round_trip(self):
        comp = CompressionUnit()
        compressed = comp.compress_data(b"a" * 1000)
        assert len(compressed) < 1000
        assert comp.decompress_data(compressed) == b"a" * 1000

    def test_zeroize_in_place(self):
        mem = SecureMemoryHandling()
        buffer = bytearray(b"leak-prone")
        mem.zeroize_data(buffer)
        assert all(b == 0 for b in buffer)


class TestPostQuantumCryptographyUnit:
    def setup_method(self):
        self.pqc = PostQuantumCryptographyUnit()

    def test_generate_kem_key_pair(self, capsys):
        pub, priv = self.pqc.generate_kem_key_pair("Kyber512")
        assert (pub, priv) == (b"dummy_public_key", b"dummy_private_key")
        assert "Kyber512" in capsys.readouterr().out

    def test_encapsulate_kem(self, capsys):
        ct, secret = self.pqc.encapsulate_kem("Kyber768", b"pub")
        assert ct == b"dummy_ciphertext"
        assert secret == b"dummy_shared_secret"
        assert "Kyber768" in capsys.readouterr().out

    def test_decapsulate_kem(self, capsys):
        secret = self.pqc.decapsulate_kem("Kyber1024", b"priv", b"ct")
        assert secret == b"dummy_shared_secret"
        assert "Kyber1024" in capsys.readouterr().out

    def test_simulate_qkd(self):
        key = self.pqc.simulate_qkd(48)
        assert len(key) == 48
        # QKD simulation must produce random output each call
        assert self.pqc.simulate_qkd(48) != key

    def test_supported_kems(self):
        assert "Kyber512" in self.pqc.supported_kems
