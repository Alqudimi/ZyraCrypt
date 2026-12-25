"""Hybrid Post-Quantum Cryptography Implementation.

Combines classical ECDH with ML-KEM for quantum-resistant key exchange
Implements NIST-standardized algorithms with side-channel resistance
"""

import contextlib
import hashlib
import json
import os
import time
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, cast

# Side-channel resistance
import nacl.secret
import nacl.utils

# Classical cryptography
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import constant_time, hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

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


class _QuantcryptKemAdapter:
    """Uniform KEM API over quantcrypt releases.

    Current quantcrypt releases (1.0+) expose ``keygen``/``encaps``/``decaps``
    with ``encaps`` returning ``(ciphertext, shared_secret)``; older releases
    exposed ``MlKem768``/``Kyber1024`` classes with ``generate_keypair`` and
    ``encapsulate`` where ``encapsulate`` returned ``(shared_secret,
    ciphertext)``. The adapter normalizes both onto the pqcrypto convention
    the engine uses: ``generate_keypair`` → ``(public, secret)``;
    ``encrypt`` → ``(ciphertext, shared_secret)``; ``decrypt`` → secret.
    """

    def __init__(self, handle: Any) -> None:
        self._handle = handle

    def generate_keypair(self) -> tuple[bytes, bytes]:
        """Return (public_key, secret_key) bytes."""
        if hasattr(self._handle, "keygen"):
            return cast(tuple[bytes, bytes], self._handle.keygen())
        return cast(tuple[bytes, bytes], self._handle.generate_keypair())

    keygen = generate_keypair

    def encrypt(self, public_key: bytes) -> tuple[bytes, bytes]:
        """Encapsulate: return (ciphertext, shared_secret)."""
        if hasattr(self._handle, "encaps"):
            return cast(tuple[bytes, bytes], self._handle.encaps(public_key))
        shared_secret, ciphertext = cast(
            tuple[bytes, bytes], self._handle.encapsulate(public_key)
        )
        return ciphertext, shared_secret

    encapsulate = encrypt

    def decrypt(self, secret_key: bytes, ciphertext: bytes) -> bytes:
        """Decapsulate: return the shared secret."""
        if hasattr(self._handle, "decaps"):
            return cast(bytes, self._handle.decaps(secret_key, ciphertext))
        return cast(bytes, self._handle.decapsulate(secret_key, ciphertext))

    decapsulate = decrypt


class _QuantcryptDssAdapter:
    """Uniform signature API over quantcrypt releases.

    Normalizes onto the same surface the engine drives on the pqcrypto side
    (``generate_keypair``/``sign``/``verify``-that-raises). quantcrypt's
    ``verify`` raises on failure by default but can return a bool under some
    releases/call styles, so a ``False`` result is converted into a raised
    error to keep the adapter's raise-on-failure contract.
    """

    def __init__(self, handle: Any) -> None:
        self._handle = handle

    def generate_keypair(self) -> tuple[bytes, bytes]:
        """Return (public_key, secret_key) bytes."""
        if hasattr(self._handle, "keygen"):
            return cast(tuple[bytes, bytes], self._handle.keygen())
        return cast(tuple[bytes, bytes], self._handle.generate_keypair())

    keygen = generate_keypair

    def sign(self, secret_key: bytes, message: bytes) -> bytes:
        """Sign ``message`` with ``secret_key``."""
        return cast(bytes, self._handle.sign(secret_key, message))

    def verify(self, public_key: bytes, message: bytes, signature: bytes) -> None:
        """Verify ``signature``; raises on mismatch."""
        result = self._handle.verify(public_key, message, signature)
        if result is False:
            raise ValueError("quantcrypt DSS verification failed")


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


# Curve aliases used by hybrid keypairs: SIGNATURE keypairs name the
# classical key ECDSA-P<bits> (generate_hybrid_signature_keypair), while the
# key-exchange material uses the raw secp<r> spelling
# (generate_hybrid_keypair). Both refer to the same NIST curves. Unknown or
# missing names fall back to the engine's configured curve.
_CLASSICAL_CURVE_ALIASES: dict[str, str] = {
    "ECDSA-P256": "secp256r1",
    "ECDSA-P384": "secp384r1",
    "ECDSA-P521": "secp521r1",
    "secp256r1": "secp256r1",
    "secp384r1": "secp384r1",
    "secp521r1": "secp521r1",
}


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
        self.pq_dss: Any = None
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
            # cryptography-based fallback below. Class names changed across
            # quantcrypt releases: current releases use the NIST names
            # (MLKEM_*), older ones shipped MlKem*/Kyber* spellings.
            with contextlib.suppress(Exception):
                kem_cls = None
                for name in ("MLKEM_768", "MlKem768", "ML_KEM_768", "Kyber1024"):
                    if hasattr(kem, name):
                        kem_cls = getattr(kem, name)
                        break
                if kem_cls is not None:
                    self.pq_kem = _QuantcryptKemAdapter(kem_cls())
                    self.library_used = "quantcrypt"
                    # Wire a signature handle when this release ships one so
                    # signing uses real ML-DSA instead of the placeholder.
                    dss_module = globals().get("dss")
                    if dss_module is not None:
                        for name in ("MLDSA_87", "MlDsa87", "Dilithium5"):
                            if hasattr(dss_module, name):
                                self.pq_dss = _QuantcryptDssAdapter(
                                    getattr(dss_module, name)()
                                )
                                break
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

        # Generate post-quantum keypair. Both pqcrypto and quantcrypt handles
        # are wrapped in adapters exposing the same uniform surface, so the
        # engine never touches library-specific spellings or return orders.
        if self.library_used in ("pqcrypto", "quantcrypt"):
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

        # Perform post-quantum key encapsulation. Both adapters normalize the
        # encapsulation result to (ciphertext, shared_secret).
        if self.library_used in ("pqcrypto", "quantcrypt"):
            pq_ciphertext, pq_shared_secret = self.pq_kem.encrypt(
                recipient_public_keys['pq']
            )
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
        if self.library_used in ("pqcrypto", "quantcrypt"):
            pq_shared_secret = self.pq_kem.decrypt(private_keys['pq'], pq_ciphertext)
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
        self, public_key_bytes: bytes, curve_name: str | None = None
    ) -> ec.EllipticCurvePublicKey:
        """Deserialize classical public key from bytes.

        ``curve_name`` is the curve the KEY declares (the
        ``algorithm_info['classical']`` entry of a hybrid signature keypair,
        e.g. ``ECDSA-P384``, or the raw ``secp384r1`` spelling used by the
        key-exchange material). The declared curve wins over the engine's
        configuration, so a signature generated at one security level
        verifies under an engine configured at any level; unknown or missing
        names fall back to the engine's configured curve.
        """
        curve_id = _CLASSICAL_CURVE_ALIASES.get(
            curve_name or "", self.security_config.classical_curve
        )
        curve: ec.EllipticCurve
        if curve_id == "secp384r1":
            curve = ec.SECP384R1()
            coord_size = 48
        elif curve_id == "secp521r1":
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

        # Generate post-quantum signature keypair. ``pq_dss`` is either None
        # or an adapter (pqcrypto or quantcrypt) exposing the uniform
        # generate_keypair surface — release-family spellings resolve inside
        # the adapters, the engine never probes attribute spellings.
        if self.library_used in ("pqcrypto", "quantcrypt") and self.pq_dss is not None:
            pq_sig_public, pq_sig_private = self.pq_dss.generate_keypair()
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
        if self.pq_dss is not None:
            pq_signature = self.pq_dss.sign(private_keys['pq'], message)
        else:
            # Placeholder for PQ signature
            pq_signature = hashlib.sha256(message + private_keys['pq'][:32]).digest()

        return {
            'classical': classical_signature,
            'pq': pq_signature,
            'algorithm_info': private_keys['algorithm_info']
        }

    def hybrid_verify(self, public_keys: dict[str, Any], message: bytes,
                     signatures: dict[str, bytes]) -> bool:
        """Verify hybrid signature.
        """
        try:
            # Verify classical signature. The curve comes from the key's own
            # algorithm_info (set by generate_hybrid_signature_keypair), so
            # verification works across engine security levels; keypairs
            # without algorithm_info fall back to this engine's curve.
            classical_public = self._deserialize_classical_public_key(
                public_keys['classical'],
                public_keys.get('algorithm_info', {}).get('classical'),
            )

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
            if self.pq_dss is not None:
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


# ---------------------------------------------------------------------------
# Hybrid signature keypair persistence
#
# ``hybrid_sign`` needs the live classical EC object ('classical_obj'), which
# exists only in the process that generated the keypair. The bundle below
# serialises BOTH halves (public + private) of a hybrid signature keypair
# under a passphrase so signing can resume in another process with sign and
# verify staying mutually consistent. The bundle is ALWAYS encrypted:
# scrypt (n=2**14, r=8, p=1) derives the AES-256-GCM key from the passphrase
# with a fresh 16-byte salt, the payload is sealed with a fresh 12-byte
# nonce, and the file is created with owner-only mode 0600.
# ---------------------------------------------------------------------------

_KEY_BUNDLE_MAGIC = b"ZCHSK1"
_KEY_BUNDLE_VERSION = 1
_KEY_BUNDLE_SALT_SIZE = 16
_KEY_BUNDLE_NONCE_SIZE = 12
# magic + version byte + salt + nonce + an AES-GCM payload that is at least
# its 16-byte authentication tag
_KEY_BUNDLE_MIN_LENGTH = (
    len(_KEY_BUNDLE_MAGIC) + 1 + _KEY_BUNDLE_SALT_SIZE + _KEY_BUNDLE_NONCE_SIZE + 16
)

# Supported classical curves for persisted signing keys, keyed by curve type:
# type → (config spelling, curve constructor)
_SUPPORTED_SIGNING_CURVES: dict[type[ec.EllipticCurve], tuple[str, type[ec.EllipticCurve]]] = {
    type(ec.SECP256R1()): ("secp256r1", ec.SECP256R1),
    type(ec.SECP384R1()): ("secp384r1", ec.SECP384R1),
    type(ec.SECP521R1()): ("secp521r1", ec.SECP521R1),
}
_SIGNING_CURVES_BY_NAME = {
    name: cls for name, cls in _SUPPORTED_SIGNING_CURVES.values()
}


def _derive_bundle_key(passphrase: str | bytes, salt: bytes) -> bytes:
    """Derive the bundle encryption key with scrypt (repo-standard parameters)."""
    password = (
        passphrase.encode("utf-8") if isinstance(passphrase, str) else bytes(passphrase)
    )
    kdf = Scrypt(salt=salt, length=32, n=2**14, r=8, p=1)
    return kdf.derive(password)


def save_hybrid_signature_keypair(
    path: str | os.PathLike[str],
    public_keys: dict[str, Any],
    private_keys: dict[str, Any],
    passphrase: str | bytes,
) -> None:
    """Persist a hybrid signature keypair to a passphrase-encrypted bundle.

    Writes both halves of the ``generate_hybrid_signature_keypair`` output so
    a signing session can resume in another process:
    ``load_hybrid_signature_keypair`` reconstructs the public keys, the
    private keys AND the live classical object ``hybrid_sign`` needs. The
    payload is sealed with scrypt (n=2**14, r=8, p=1) + AES-256-GCM under a
    fresh salt and nonce, and the file is created (or overwritten) with
    owner-only mode 0600 (the bundle contains secret key material).

    Args:
        path: Destination file path (overwritten if it exists).
        public_keys: Public half as returned by
            ``generate_hybrid_signature_keypair``.
        private_keys: Private half as returned by
            ``generate_hybrid_signature_keypair``; must contain the live
            ``classical_obj`` EC key.
        passphrase: Non-empty protecting passphrase (str or bytes).

    Raises:
        ValueError: If the passphrase is empty, a required keypair field is
            missing, or the classical curve is not P-256/P-384/P-521.
    """
    if not passphrase:
        raise ValueError("passphrase must be a non-empty string or bytes")
    classical_obj = private_keys.get("classical_obj")
    if classical_obj is None:
        raise ValueError(
            "private_keys must contain 'classical_obj' (the live classical EC key)"
        )
    curve_entry = _SUPPORTED_SIGNING_CURVES.get(type(classical_obj.curve))
    if curve_entry is None:
        raise ValueError(
            "unsupported classical curve for hybrid signing keys: "
            f"{type(classical_obj.curve).__name__}"
        )
    curve_name, curve_cls = curve_entry
    for container, field in ((public_keys, "pq"), (private_keys, "pq")):
        if field not in container:
            raise ValueError(f"keypair dict is missing '{field}'")
    for container in (public_keys, private_keys):
        if "algorithm_info" not in container:
            raise ValueError("keypair dict is missing 'algorithm_info'")

    coord_size = (curve_cls().key_size + 7) // 8
    numbers = classical_obj.private_numbers()
    public_numbers = numbers.public_numbers
    bundle = {
        "version": _KEY_BUNDLE_VERSION,
        "curve": curve_name,
        "classical_public": (
            public_numbers.x.to_bytes(coord_size, "big")
            + public_numbers.y.to_bytes(coord_size, "big")
        ).hex(),
        "classical_private": numbers.private_value.to_bytes(coord_size, "big").hex(),
        "pq_public": bytes(public_keys["pq"]).hex(),
        "pq_private": bytes(private_keys["pq"]).hex(),
        "algorithm_info_public": public_keys["algorithm_info"],
        "algorithm_info_private": private_keys["algorithm_info"],
    }

    salt = os.urandom(_KEY_BUNDLE_SALT_SIZE)
    nonce = os.urandom(_KEY_BUNDLE_NONCE_SIZE)
    key = _derive_bundle_key(passphrase, salt)
    payload = json.dumps(bundle, sort_keys=True, default=str).encode("utf-8")
    ciphertext = AESGCM(key).encrypt(nonce, payload, None)
    blob = _KEY_BUNDLE_MAGIC + bytes([_KEY_BUNDLE_VERSION]) + salt + nonce + ciphertext

    fd = os.open(os.fspath(path), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        # os.open's mode argument applies only on CREATE; on OVERWRITE the
        # pre-existing permissions survive, so an earlier 0644 (or wider)
        # bundle would stay world-readable after a re-save. Tighten explicitly.
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as handle:
            fd = -1  # ownership transferred to the file object
            handle.write(blob)
    except BaseException:
        if fd >= 0:
            os.close(fd)
        raise


def load_hybrid_signature_keypair(
    path: str | os.PathLike[str],
    passphrase: str | bytes,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Load a hybrid signature keypair saved by ``save_hybrid_signature_keypair``.

    Rebuilds the exact dict pair ``generate_hybrid_signature_keypair``
    returned — including the live classical EC object — so ``hybrid_sign``
    and ``hybrid_verify`` work identically in the new process.

    Args:
        path: Bundle file path.
        passphrase: The protecting passphrase (str or bytes).

    Returns:
        The ``(public_keys, private_keys)`` pair matching the original
        keypair dicts.

    Raises:
        ValueError: If the passphrase is empty.
        CorruptedDataError: If the file is not a bundle, was written by a
            different bundle version, or its payload is malformed.
        WrongPasswordError: If the passphrase is wrong or the bundle was
            modified after it was written (AES-GCM authentication failure).
        FileNotFoundError: If ``path`` does not exist.
    """
    if not passphrase:
        raise ValueError("passphrase must be a non-empty string or bytes")
    from zyracrypt.simple import CorruptedDataError, WrongPasswordError

    blob = Path(path).read_bytes()
    if (
        len(blob) < _KEY_BUNDLE_MIN_LENGTH
        or blob[: len(_KEY_BUNDLE_MAGIC)] != _KEY_BUNDLE_MAGIC
    ):
        raise CorruptedDataError(
            "Not a ZyraCrypt hybrid signature key bundle (bad magic or truncated)"
        )
    version = blob[len(_KEY_BUNDLE_MAGIC)]
    if version != _KEY_BUNDLE_VERSION:
        raise CorruptedDataError(f"Unsupported key bundle version: {version}")
    header_end = len(_KEY_BUNDLE_MAGIC) + 1
    salt = blob[header_end : header_end + _KEY_BUNDLE_SALT_SIZE]
    nonce = blob[
        header_end + _KEY_BUNDLE_SALT_SIZE : header_end
        + _KEY_BUNDLE_SALT_SIZE
        + _KEY_BUNDLE_NONCE_SIZE
    ]
    ciphertext = blob[header_end + _KEY_BUNDLE_SALT_SIZE + _KEY_BUNDLE_NONCE_SIZE :]
    key = _derive_bundle_key(passphrase, salt)
    try:
        payload = AESGCM(key).decrypt(nonce, ciphertext, None)
    except InvalidTag:
        raise WrongPasswordError(
            "hybrid key bundle decryption failed — wrong passphrase or corrupted bundle"
        ) from None

    try:
        bundle = json.loads(payload.decode("utf-8"))
        curve_cls = _SIGNING_CURVES_BY_NAME[bundle["curve"]]
        coord_size = (curve_cls().key_size + 7) // 8
        pub_blob = bytes.fromhex(bundle["classical_public"])
        scalar = int.from_bytes(bytes.fromhex(bundle["classical_private"]), "big")
        classical_obj = ec.EllipticCurvePrivateNumbers(
            scalar,
            ec.EllipticCurvePublicNumbers(
                int.from_bytes(pub_blob[:coord_size], "big"),
                int.from_bytes(pub_blob[coord_size:], "big"),
                curve_cls(),
            ),
        ).private_key()
        public_keys = {
            "classical": pub_blob,
            "pq": bytes.fromhex(bundle["pq_public"]),
            "algorithm_info": bundle["algorithm_info_public"],
        }
        private_keys = {
            "classical": bytes.fromhex(bundle["classical_private"]),
            "classical_obj": classical_obj,
            "pq": bytes.fromhex(bundle["pq_private"]),
            "algorithm_info": bundle["algorithm_info_private"],
        }
    except (AttributeError, KeyError, TypeError, ValueError) as exc:
        raise CorruptedDataError(f"Malformed hybrid key bundle payload: {exc}") from None

    return public_keys, private_keys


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
