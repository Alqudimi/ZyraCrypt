"""Key-exchange helpers.

Modern ECDH (recommended) plus a legacy finite-field Diffie-Hellman (FFDH)
path kept only for backward compatibility. FFDH is deprecated by the
underlying ``cryptography`` library and will be removed upstream, therefore
importing this module no longer leaks ``CryptographyDeprecationWarning``;
instead a single ``DeprecationWarning`` is emitted when a legacy DH API is
actually called (see ``_warn_legacy_dh``).
"""

from __future__ import annotations

import warnings

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# Import of the deprecated FFDH module must stay silent at import time.
from cryptography.utils import CryptographyDeprecationWarning

with warnings.catch_warnings():
    warnings.simplefilter("ignore", CryptographyDeprecationWarning)
    from cryptography.hazmat.primitives.asymmetric import dh

_INFO = b"handshake data"


def _warn_legacy_dh() -> None:
    """Surface our own deprecation notice when legacy DH is used."""
    warnings.warn(
        "Finite-field Diffie-Hellman (FFDH) is legacy and will be removed in "
        "a future ZyraCrypt release; use ECDH (generate_ecdh_key_pair / "
        "derive_shared_secret_ecdh) instead.",
        DeprecationWarning,
        stacklevel=3,
    )


class KeyExchange:
    """ECDH (recommended) and finite-field DH key exchange helpers."""
    def __init__(self) -> None:
        """Initialize the key exchange helpers."""
        pass

    # ------------------------------------------------------------------
    # ECDH (recommended)
    # ------------------------------------------------------------------
    def generate_ecdh_key_pair(
        self, curve=ec.SECP256R1()
    ) -> tuple[ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey]:
        """Generates an ECDH key pair."""
        private_key = ec.generate_private_key(curve)
        public_key = private_key.public_key()
        return private_key, public_key

    def derive_shared_secret_ecdh(
        self,
        private_key: ec.EllipticCurvePrivateKey,
        peer_public_key: ec.EllipticCurvePublicKey,
        length: int = 32,
    ) -> bytes:
        """Derives an HKDF-stretched shared secret using ECDH."""
        shared_key = private_key.exchange(ec.ECDH(), peer_public_key)
        derived_key = HKDF(
            algorithm=hashes.SHA256(),
            length=length,
            salt=None,
            info=_INFO,
        ).derive(shared_key)
        return derived_key

    # ------------------------------------------------------------------
    # Legacy finite-field DH (deprecated - kept for backward compatibility)
    # ------------------------------------------------------------------
    def generate_dh_parameters(self, prime_length: int = 2048) -> dh.DHParameters:
        """Generates legacy Diffie-Hellman parameters.

        Emits a ``DeprecationWarning``: use ECDH instead.
        """
        _warn_legacy_dh()
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", CryptographyDeprecationWarning)
            parameters = dh.generate_parameters(generator=2, key_size=prime_length)
        return parameters

    def generate_dh_key_pair(
        self, parameters: dh.DHParameters
    ) -> tuple[dh.DHPrivateKey, dh.DHPublicKey]:
        """Generates a legacy Diffie-Hellman key pair from parameters.

        Emits a ``DeprecationWarning``: use ECDH instead.
        """
        _warn_legacy_dh()
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", CryptographyDeprecationWarning)
            private_key = parameters.generate_private_key()
        public_key = private_key.public_key()
        return private_key, public_key

    def derive_shared_secret_dh(
        self,
        private_key: dh.DHPrivateKey,
        peer_public_key: dh.DHPublicKey,
        length: int = 32,
    ) -> bytes:
        """Derives an HKDF-stretched shared secret using legacy DH.

        Emits a ``DeprecationWarning``: use ECDH instead.
        """
        _warn_legacy_dh()
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", CryptographyDeprecationWarning)
            shared_key = private_key.exchange(peer_public_key)
        derived_key = HKDF(
            algorithm=hashes.SHA256(),
            length=length,
            salt=None,
            info=_INFO,
        ).derive(shared_key)
        return derived_key
