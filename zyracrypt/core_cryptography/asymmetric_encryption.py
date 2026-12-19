"""Classical asymmetric primitives: RSA-OAEP encryption and ECC (ECDSA) signing."""


from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa


class AsymmetricEncryption:
    """RSA-OAEP encryption/decryption and ECC key generation, signing and verification."""
    def __init__(self) -> None:
        """Initialize the asymmetric encryption helpers."""
        pass

    def generate_rsa_key_pair(self, public_exponent: int = 65537,
        key_size: int = 2048) -> tuple[rsa.RSAPrivateKey, rsa.RSAPublicKey]:
        """Generate an RSA key pair.

        Args:
            public_exponent: RSA public exponent (default 65537).
            key_size: Modulus size in bits (default 2048).

        Returns:
            Tuple ``(private_key, public_key)``.
        """
        private_key = rsa.generate_private_key(
            public_exponent=public_exponent,
            key_size=key_size
        )
        public_key = private_key.public_key()
        return private_key, public_key

    def encrypt_rsa_oaep(self, public_key: rsa.RSAPublicKey, plaintext: bytes) -> bytes:
        """Encrypt ``plaintext`` with RSA-OAEP (MGF1/SHA-256) using ``public_key``."""
        ciphertext = public_key.encrypt(
            plaintext,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        return ciphertext

    def decrypt_rsa_oaep(self, private_key: rsa.RSAPrivateKey, ciphertext: bytes) -> bytes:
        """Decrypt RSA-OAEP ciphertext (MGF1/SHA-256) with ``private_key``."""
        plaintext = private_key.decrypt(
            ciphertext,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        return plaintext

    def generate_ecc_key_pair(self, curve=ec.SECP256R1()) -> tuple[ec.EllipticCurvePrivateKey,
        ec.EllipticCurvePublicKey]:
        """Generate an ECC key pair on ``curve`` (default P-256)."""
        private_key = ec.generate_private_key(curve)
        public_key = private_key.public_key()
        return private_key, public_key

    def sign_ecc(self, private_key: ec.EllipticCurvePrivateKey, data: bytes) -> bytes:
        """Sign ``data`` with ECDSA over SHA-256 using ``private_key``."""
        signature = private_key.sign(
            data,
            ec.ECDSA(hashes.SHA256())
        )
        return signature

    def verify_ecc(self, public_key: ec.EllipticCurvePublicKey, data: bytes,
        signature: bytes) -> bool:
        """Verify an ECDSA signature.

        Returns:
            ``True`` when the signature is valid, ``False`` otherwise.
        """
        try:
            public_key.verify(
                signature,
                data,
                ec.ECDSA(hashes.SHA256())
            )
            return True
        except InvalidSignature:
            return False



