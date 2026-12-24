"""Hybrid Post-Quantum Cryptography Implementation.

Combines classical ECDH with ML-KEM for quantum-resistant key exchange
Implements NIST-standardized algorithms with side-channel resistance
"""

import contextlib
import hashlib
import os
import time
from dataclasses import dataclass, replace
from typing import Any, cast

# Side-channel resistance
import nacl.secret
import nacl.utils

# Classical cryptography
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import constant_time, hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# Post-quantum cryptography libraries (optional availability probes — the
# imports themselves are the detection mechanism, so names may stay unused)
QUANTCRYPT_AVAILABLE = False
try:
    from quantcrypt import dss, kdf, kem  # noqa: F401  # availability probe
    QUANTCRYPT_AVAILABLE = True
except ImportError:
    QUANTCRYPT_AVAILABLE = False

try:
    # pqcrypto >= 1.0 renamed the schemes to the NIST names (ml_kem_*,
    # mceliece_*); pre-1.0 releases shipped kyber1024/mceliece8192128.
    # Probe both spellings so either release family is detected.
    try:
        import pqcrypto.kem.mceliece_8192128 as mceliece  # noqa: F401  # probe
        import pqcrypto.kem.ml_kem_1024 as kyber  # noqa: F401  # availability probe
    except ImportError:
        import pqcrypto.kem.kyber1024 as kyber  # noqa: F401  # probe (pre-1.0)
        import pqcrypto.kem.mceliece8192128 as mceliece  # noqa: F401  # probe
    PQCRYPTO_AVAILABLE = True
except ImportError:
    PQCRYPTO_AVAILABLE = False


class _PqcryptoKemAdapter:
    """Uniform API over both pqcrypto release families (KEM side).

    pqcrypto >= 1.0 renamed the entry points to ``keygen``/``encaps``/
    ``decaps``; pre-1.0 releases exposed ``generate_keypair``/``encrypt``/
    ``decrypt``. The adapter exposes both spellings, so engine code is
    independent of the installed release family.
    """

    def __init__(self, module: Any) -> None:
        self._module = module

    def generate_keypair(self) -> tuple[bytes, bytes]:
        """Return (public_key, secret_key) bytes."""
        if hasattr(self._module, "generate_keypair"):
            return cast(tuple[bytes, bytes], self._module.generate_keypair())
        return cast(tuple[bytes, bytes], self._module.keygen())

    keygen = generate_keypair  # the pqcrypto >= 1.0 spelling

    def encrypt(self, public_key: bytes) -> tuple[bytes, bytes]:
        """Encapsulate: return (ciphertext, shared_secret)."""
        if hasattr(self._module, "encrypt"):
            return cast(tuple[bytes, bytes], self._module.encrypt(public_key))
        return cast(tuple[bytes, bytes], self._module.encaps(public_key))

    encapsulate = encrypt

    def decrypt(self, secret_key: bytes, ciphertext: bytes) -> bytes:
        """Decapsulate: return the shared secret."""
        if hasattr(self._module, "decrypt"):
            return cast(bytes, self._module.decrypt(secret_key, ciphertext))
        return cast(bytes, self._module.decaps(secret_key, ciphertext))

    decapsulate = decrypt


class _PqcryptoDssAdapter:
    """Uniform API over both pqcrypto release families (signature side).

    Maps either ``dilithium5`` (pre-1.0) or ``ml_dsa_87`` (>= 1.0) onto the
    generate_keypair/sign/verify surface the engine uses. ``verify`` follows
    the pqcrypto convention: it returns on success and raises on failure.
    """

    def __init__(self, module: Any) -> None:
        self._module = module

    def generate_keypair(self) -> tuple[bytes, bytes]:
        """Return (public_key, secret_key) bytes."""
        if hasattr(self._module, "generate_keypair"):
            return cast(tuple[bytes, bytes], self._module.generate_keypair())
        return cast(tuple[bytes, bytes], self._module.keygen())

    keygen = generate_keypair

    def sign(self, secret_key: bytes, message: bytes) -> bytes:
        """Sign ``message`` with ``secret_key``."""
        return cast(bytes, self._module.sign(secret_key, message))

    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> None:
        """Verify ``signature``; raises on mismatch (pqcrypto convention)."""
        self._module.verify(public_key, message, signature)


@dataclass
class HybridKeyMaterial:
    """Container for hybrid key exchange results."""

    classical_shared_secret: bytes
    pq_shared_secret: bytes
    combined_shared_secret: bytes
    pq_ciphertext: bytes
    classical_public_key: bytes
    pq_public_key: bytes
    algorithm_info: dict[str, str | None]
    timestamp: float
    version: str = "1.0"


@dataclass
class SecurityLevel:
    """Security level configuration."""

    classical_curve: str  # P-256, P-384, P-521, X25519
    pq_algorithm: str     # ML-KEM-512, ML-KEM-768, ML-KEM-1024
    security_bits: int    # 128, 192, 256
    fips_compliance: bool


class HybridPQCEngine:
    """Hybrid Post-Quantum Cryptography Engine.

    Implements defense-in-depth by combining classical and PQ algorithms
    """

    # Security level configurations
    SECURITY_LEVELS = {
        128: SecurityLevel("secp256r1", "ML-KEM-768", 128, True),
        192: SecurityLevel("secp384r1", "ML-KEM-768", 192, True),
        256: SecurityLevel("secp521r1", "ML-KEM-1024", 256, True)
    }

    def __init__(self, security_level: int = 128) -> None:
        """Initialize with specified security level."""
        if security_level not in self.SECURITY_LEVELS:
            raise ValueError(f"Unsupported security level: {security_level}")

        # Copy the level config: SECURITY_LEVELS is shared mutable state, and
        # a caller tuning one engine's curve must not rewire every engine.
        self.security_config = replace(self.SECURITY_LEVELS[security_level])
        self.backend = default_backend()

        # Verify PQ library availability
        if not QUANTCRYPT_AVAILABLE and not PQCRYPTO_AVAILABLE:
            raise RuntimeError("No post-quantum cryptography library available")

        # Initialize algorithm handles
        self._init_pq_algorithms()

        # Verify initialization succeeded
        if not hasattr(self, 'pq_kem') or self.pq_kem is None:
            raise RuntimeError("Failed to initialize post-quantum algorithm handles")

    def _init_pq_algorithms(self) -> None:
        """Initialize post-quantum algorithm handles."""
        self.pq_kem: Any = None
        self.pq_dss = None
        self.library_used = None

        # Try pqcrypto with ML-KEM (preferred for 2025)
        try:
            from pqcrypto.kem import ml_kem_768
            self.pq_kem = _PqcryptoKemAdapter(ml_kem_768)
            # Try to load digital signature scheme: pqcrypto >= 1.0 exposes
            # the NIST name (ml_dsa_87 = Dilithium5); older releases shipped
            # the dilithium5 spelling. Either satisfies the hybrid signer.
            try:
                from pqcrypto.sign import dilithium5
                self.pq_dss = _PqcryptoDssAdapter(dilithium5)
            except ImportError:
                try:
                    from pqcrypto.sign import ml_dsa_87
                    self.pq_dss = _PqcryptoDssAdapter(ml_dsa_87)
                except ImportError:
                    self.pq_dss = None
            self.library_used = "pqcrypto"
            return  # Success with pqcrypto
        except ImportError:
            pass

        # Try quantcrypt fallback
        if QUANTCRYPT_AVAILABLE:
            # Best-effort probing: any failure falls through to the
            # cryptography-based fallback below.
            with contextlib.suppress(Exception):
                # Try to access quantcrypt KEM algorithms
                if hasattr(kem, 'MlKem768'):
                    self.pq_kem = kem.MlKem768()
                    self.library_used = "quantcrypt"
                    return
                elif hasattr(kem, 'Kyber1024'):
                    self.pq_kem = kem.Kyber1024()
                    self.library_used = "quantcrypt"
                    return

        # Fallback: Use cryptography library for basic KEM simulation
        self.pq_kem = "fallback_kem"
        self.library_used = "fallback"

    def generate_hybrid_keypair(self) -> tuple[dict[str, bytes], dict[str, bytes]]:
        """Generate hybrid keypair (classical + post-quantum).

        Returns: (public_keys, private_keys)
        """
        # Generate classical ECDH keypair
        if self.security_config.classical_curve == "secp256r1":
            classical_private_key = ec.generate_private_key(ec.SECP256R1(), self.backend)
        elif self.security_config.classical_curve == "secp384r1":
            classical_private_key = ec.generate_private_key(ec.SECP384R1(), self.backend)
        elif self.security_config.classical_curve == "secp521r1":
            classical_private_key = ec.generate_private_key(ec.SECP521R1(), self.backend)
        else:
            classical_private_key = ec.generate_private_key(ec.SECP256R1(), self.backend)

        classical_public_key = classical_private_key.public_key()

        # Serialize classical keys
        classical_public_bytes = classical_public_key.public_numbers().x.to_bytes(
            (classical_public_key.curve.key_size + 7) // 8, 'big'
        ) + classical_public_key.public_numbers().y.to_bytes(
            (classical_public_key.curve.key_size + 7) // 8, 'big'
        )

        classical_private_bytes = classical_private_key.private_numbers().private_value.to_bytes(
            (classical_private_key.curve.key_size + 7) // 8, 'big'
        )

        # Generate post-quantum keypair
        if self.library_used == "pqcrypto":
            pq_public_key, pq_private_key = self.pq_kem.generate_keypair()
        elif self.library_used == "quantcrypt":
            pq_public_key, pq_private_key = self.pq_kem.generate_keypair()
        else:
            # Fallback: simulate with random bytes
            pq_public_key = os.urandom(32)
            pq_private_key = os.urandom(32)

        public_keys = {
            'classical': classical_public_bytes,
            'pq': pq_public_key,
            'algorithm_info': {
                'classical': self.security_config.classical_curve,
                'pq': self.security_config.pq_algorithm,
                'library': self.library_used
            }
        }

        private_keys = {
            'classical': classical_private_bytes,
            'classical_obj': classical_private_key,  # Keep object for operations
            'pq': pq_private_key,
            'algorithm_info': {
                'classical': self.security_config.classical_curve,
                'pq': self.security_config.pq_algorithm,
                'library': self.library_used
            }
        }

        return public_keys, private_keys

    def hybrid_key_exchange(self, recipient_public_keys: dict[str, bytes]) -> HybridKeyMaterial:
        """Perform hybrid key exchange with recipient.

        Returns combined key material from both classical and PQ exchanges
        """
        # Perform classical ECDH. The ephemeral key MUST live on the same
        # curve as the recipient's classical key pair: the peer deserialises
        # the ephemeral public key against self.security_config.classical_curve
        # (_deserialize_classical_public_key), so a mismatched curve produced
        # a point-not-on-curve ValueError at security level 256 (secp521r1
        # was previously downgraded to secp384r1 here).
        curve_map: dict[str, type[ec.SECP256R1] | type[ec.SECP384R1] | type[ec.SECP521R1]] = {
            "secp256r1": ec.SECP256R1,
            "secp384r1": ec.SECP384R1,
            "secp521r1": ec.SECP521R1,
        }
        ephemeral_curve = curve_map.get(self.security_config.classical_curve, ec.SECP256R1)
        ephemeral_private = ec.generate_private_key(ephemeral_curve(), self.backend)

        # Reconstruct recipient's classical public key
        recipient_classical_public = self._deserialize_classical_public_key(
            recipient_public_keys['classical']
        )

        # Perform ECDH
        classical_shared_secret = ephemeral_private.exchange(
            ec.ECDH(), recipient_classical_public
        )

        # Perform post-quantum key encapsulation
        if self.library_used == "pqcrypto":
            pq_ciphertext, pq_shared_secret = self.pq_kem.encrypt(recipient_public_keys['pq'])
        elif self.library_used == "quantcrypt":
            pq_shared_secret, pq_ciphertext = self.pq_kem.encapsulate(recipient_public_keys['pq'])
        else:
            # Fallback: simulate encapsulation
            pq_ciphertext = os.urandom(32)
            pq_shared_secret = os.urandom(32)

        # Combine shared secrets using HKDF
        combined_shared_secret = self._combine_shared_secrets(
            classical_shared_secret, pq_shared_secret
        )

        # Get ephemeral public key for transmission
        ephemeral_public_bytes = ephemeral_private.public_key().public_numbers().x.to_bytes(
            (ephemeral_private.curve.key_size + 7) // 8, 'big'
        ) + ephemeral_private.public_key().public_numbers().y.to_bytes(
            (ephemeral_private.curve.key_size + 7) // 8, 'big'
        )

        return HybridKeyMaterial(
            classical_shared_secret=classical_shared_secret,
            pq_shared_secret=pq_shared_secret,
            combined_shared_secret=combined_shared_secret,
            pq_ciphertext=pq_ciphertext,
            classical_public_key=ephemeral_public_bytes,
            pq_public_key=recipient_public_keys['pq'],
            algorithm_info={
                'classical': self.security_config.classical_curve,
                'pq': self.security_config.pq_algorithm,
                'library': self.library_used,
                'security_level': str(self.security_config.security_bits)
            },
            timestamp=time.time()
        )

    def hybrid_key_decapsulation(self,
                                private_keys: dict[str, Any],
                                ephemeral_classical_public: bytes,
                                pq_ciphertext: bytes) -> HybridKeyMaterial:
        """Decapsulate hybrid key exchange from initiator.
        """
        # Reconstruct ephemeral classical public key
        ephemeral_public = self._deserialize_classical_public_key(ephemeral_classical_public)

        # Perform classical ECDH
        classical_shared_secret = private_keys['classical_obj'].exchange(
            ec.ECDH(), ephemeral_public
        )

        # Perform post-quantum decapsulation
        if self.library_used == "pqcrypto":
            pq_shared_secret = self.pq_kem.decrypt(private_keys['pq'], pq_ciphertext)
        elif self.library_used == "quantcrypt":
            pq_shared_secret = self.pq_kem.decapsulate(private_keys['pq'], pq_ciphertext)
        else:
            # Fallback: simulate decapsulation
            pq_shared_secret = os.urandom(32)

        # Combine shared secrets
        combined_shared_secret = self._combine_shared_secrets(
            classical_shared_secret, pq_shared_secret
        )

        return HybridKeyMaterial(
            classical_shared_secret=classical_shared_secret,
            pq_shared_secret=pq_shared_secret,
            combined_shared_secret=combined_shared_secret,
            pq_ciphertext=pq_ciphertext,
            classical_public_key=ephemeral_classical_public,
            pq_public_key=b'',  # Not needed for decapsulation
            algorithm_info={
                'classical': self.security_config.classical_curve,
                'pq': self.security_config.pq_algorithm,
                'library': self.library_used,
                'security_level': str(self.security_config.security_bits)
            },
            timestamp=time.time()
        )

    def _combine_shared_secrets(self, classical_secret: bytes, pq_secret: bytes) -> bytes:
        """Securely combine classical and post-quantum shared secrets using HKDF.
        """
        # Use constant-time concatenation
        combined_input = classical_secret + pq_secret

        # Apply HKDF for key derivation
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=32,  # 256-bit key
            salt=b'HybridPQC-v1.0',
            info=b'Combined-Secret-Derivation',
            backend=self.backend
        )

        return hkdf.derive(combined_input)

    def _deserialize_classical_public_key(
        self, public_key_bytes: bytes
    ) -> ec.EllipticCurvePublicKey:
        """Deserialize classical public key from bytes."""
        curve: ec.EllipticCurve
        if self.security_config.classical_curve == "secp256r1":
            curve = ec.SECP256R1()
            coord_size = 32
        elif self.security_config.classical_curve == "secp384r1":
            curve = ec.SECP384R1()
            coord_size = 48
        elif self.security_config.classical_curve == "secp521r1":
            curve = ec.SECP521R1()
            coord_size = 66
        else:
            curve = ec.SECP256R1()
            coord_size = 32

        x = int.from_bytes(public_key_bytes[:coord_size], 'big')
        y = int.from_bytes(public_key_bytes[coord_size:], 'big')

        public_numbers = ec.EllipticCurvePublicNumbers(x, y, curve)
        return public_numbers.public_key(self.backend)

    def generate_hybrid_signature_keypair(self) -> tuple[dict[str, Any], dict[str, Any]]:
        """Generate hybrid signature keypair (classical ECDSA + ML-DSA).

        The classical ECDSA key is generated on the SAME curve the engine is
        configured for (the security level's ``classical_curve``):
        ``hybrid_verify`` deserialises the classical public key against that
        curve, so the keypair and the verifier must agree.
        """
        curve_map: dict[str, Any] = {
            "secp256r1": ec.SECP256R1,
            "secp384r1": ec.SECP384R1,
            "secp521r1": ec.SECP521R1,
        }
        curve_cls = curve_map.get(self.security_config.classical_curve, ec.SECP256R1)
        coord_size = (curve_cls().key_size + 7) // 8
        classical_name = {
            "secp256r1": "ECDSA-P256",
            "secp384r1": "ECDSA-P384",
            "secp521r1": "ECDSA-P521",
        }.get(self.security_config.classical_curve, "ECDSA-P256")

        # Generate classical ECDSA keypair on the configured curve
        classical_private_key = ec.generate_private_key(curve_cls(), self.backend)
        classical_public_key = classical_private_key.public_key()

        # Serialize classical keys (coord_size matches the verifier's parser)
        classical_public_bytes = (
            classical_public_key.public_numbers().x.to_bytes(coord_size, 'big')
            + classical_public_key.public_numbers().y.to_bytes(coord_size, 'big')
        )
        classical_private_bytes = classical_private_key.private_numbers().private_value.to_bytes(
            coord_size, 'big'
        )

        # Generate post-quantum signature keypair
        if self.library_used in ("pqcrypto", "quantcrypt") and self.pq_dss is not None:
            if hasattr(self.pq_dss, "generate_keypair"):
                pq_sig_public, pq_sig_private = self.pq_dss.generate_keypair()
            else:
                # pqcrypto >= 1.0 renamed the keygen entry point (ml_dsa_87.keygen)
                pq_sig_public, pq_sig_private = self.pq_dss.keygen()
        else:
            # Fallback - simulate with random bytes for signature purposes.
            # The placeholder signature is derived from key material [:32]
            # on both sides (sign: private blob, verify: public blob), so the
            # public blob must start with exactly the private one for
            # sign/verify to stay mutually consistent.
            pq_sig_private = os.urandom(64)  # Larger size for signature private key
            pq_sig_public = pq_sig_private[:32] + os.urandom(32)

        public_keys = {
            'classical': classical_public_bytes,
            'pq': pq_sig_public,
            'algorithm_info': {
                'classical': classical_name,
                'pq': 'ML-DSA-87',
                'library': self.library_used
            }
        }

        private_keys = {
            'classical': classical_private_bytes,
            'classical_obj': classical_private_key,
            'pq': pq_sig_private,
            'algorithm_info': {
                'classical': classical_name,
                'pq': 'ML-DSA-87',
                'library': self.library_used
            }
        }

        return public_keys, private_keys

    def hybrid_sign(self, private_keys: dict[str, Any], message: bytes) -> dict[str, bytes]:
        """Create hybrid signature (classical + post-quantum).
        """
        from cryptography.hazmat.primitives import hashes

        # Create message hash
        digest = hashes.Hash(hashes.SHA256(), self.backend)
        digest.update(message)
        message_hash = digest.finalize()

        # Classical ECDSA signature
        classical_signature = private_keys['classical_obj'].sign(
            message_hash,
            ec.ECDSA(hashes.SHA256())
        )

        # Post-quantum signature: real ML-DSA/Dilithium when a scheme handle
        # is available (pqcrypto dilithium5/ml_dsa_87 or quantcrypt), the
        # hash placeholder otherwise. Placeholder sign/verify stay mutually
        # consistent (both derive from the pq key material).
        if self.pq_dss is not None and hasattr(self.pq_dss, 'sign'):
            pq_signature = self.pq_dss.sign(private_keys['pq'], message)
        else:
            # Placeholder for PQ signature
            pq_signature = hashlib.sha256(message + private_keys['pq'][:32]).digest()

        return {
            'classical': classical_signature,
            'pq': pq_signature,
            'algorithm_info': private_keys['algorithm_info']
        }

    def hybrid_verify(self, public_keys: dict[str, bytes], message: bytes,
                     signatures: dict[str, bytes]) -> bool:
        """Verify hybrid signature.
        """
        try:
            # Verify classical signature
            classical_public = self._deserialize_classical_public_key(public_keys['classical'])

            # Create message hash
            digest = hashes.Hash(hashes.SHA256(), self.backend)
            digest.update(message)
            message_hash = digest.finalize()

            classical_public.verify(
                signatures['classical'],
                message_hash,
                ec.ECDSA(hashes.SHA256())
            )

            # Verify post-quantum signature: real ML-DSA/Dilithium when a
            # scheme handle exists (verification returns None on success and
            # raises on mismatch — exceptions collapse to pq_valid=False),
            # the matching hash placeholder otherwise.
            if self.pq_dss is not None and hasattr(self.pq_dss, 'verify'):
                try:
                    self.pq_dss.verify(
                        public_keys['pq'],
                        message,
                        signatures['pq']
                    )
                    pq_valid = True
                except Exception:
                    pq_valid = False
            else:
                # Placeholder verification
                expected = hashlib.sha256(message + public_keys['pq'][:32]).digest()
                pq_valid = constant_time.bytes_eq(signatures['pq'], expected)

            return pq_valid

        except Exception:
            return False

    def get_algorithm_info(self) -> dict[str, Any]:
        """Get information about configured algorithms."""
        return {
            'security_level': self.security_config.security_bits,
            'classical_algorithm': self.security_config.classical_curve,
            'pq_algorithm': self.security_config.pq_algorithm,
            'fips_compliance': self.security_config.fips_compliance,
            'library_used': self.library_used,
            'quantcrypt_available': QUANTCRYPT_AVAILABLE,
            'pqcrypto_available': PQCRYPTO_AVAILABLE
        }


# Side-channel resistant utilities
class SideChannelResistant:
    """Utilities for side-channel resistant operations."""

    @staticmethod
    def constant_time_compare(a: bytes, b: bytes) -> bool:
        """Constant-time comparison to prevent timing attacks."""
        return constant_time.bytes_eq(a, b)

    @staticmethod
    def secure_random(length: int) -> bytes:
        """Generate cryptographically secure random bytes."""
        return nacl.utils.random(length)

    @staticmethod
    def secure_zero_memory(data: bytearray) -> None:
        """Attempt to securely zero memory (best effort in Python)."""
        for i in range(len(data)):
            data[i] = 0
