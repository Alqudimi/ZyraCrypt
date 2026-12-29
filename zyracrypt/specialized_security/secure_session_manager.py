"""In-memory secure session registry with URL-safe random session identifiers."""


import secrets
import time
from typing import Any


class SecureSessionManager:
    """Creates and stores session records keyed by cryptographically random IDs."""
    def __init__(self) -> None:
        """Initialize an empty session registry."""
        self.sessions: dict[str, dict[str, Any]] = {}

    def create_session(self) -> str:
        """Creates a new secure session and returns its ID.

        Returns:
            A cryptographically random, URL-safe session identifier.

        Notes:
            The stored ``created_at`` value is a wall-clock epoch timestamp
            (``time.time()``) — comparable with other timestamps and safe for
            ``datetime.fromtimestamp()`` consumers.
        """
        session_id = secrets.token_urlsafe(32) # Generate a secure, URL-safe session ID
        self.sessions[session_id] = {"created_at": time.time()} # Store creation timestamp
        return session_id

    def get_session_data(self, session_id: str) -> dict[str, Any]:
        """Retrieves data for a given session ID."""
        if session_id not in self.sessions:
            raise KeyError(f"Session ID {session_id} not found.")
        return self.sessions[session_id]

    def set_session_data(self, session_id: str, data: dict[str, Any]) -> None:
        """Sets or updates data for a given session ID."""
        if session_id not in self.sessions:
            raise KeyError(f"Session ID {session_id} not found. Create session first.")
        self.sessions[session_id].update(data)

    def destroy_session(self, session_id: str) -> None:
        """Destroys a session, removing all its data."""
        if session_id in self.sessions:
            del self.sessions[session_id]

    # The original generate_session_keys function is for key exchange, not session management.
    # It can be kept if needed for other purposes, but it's not part of basic session lifecycle.
    # from cryptography.hazmat.primitives.asymmetric import ec
    # from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    # from cryptography.hazmat.primitives import hashes
    # from cryptography.hazhat.backends import default_backend

    # def generate_session_keys(self, private_key: ec.EllipticCurvePrivateKey,
    #                            peer_public_key: ec.EllipticCurvePublicKey,
    #                            length: int = 32) -> bytes:
    #     """Generates a shared session key using ECDH for Perfect Forward Secrecy."""
    #     shared_key = private_key.exchange(ec.ECDH(), peer_public_key)
    #     derived_key = HKDF(
    #         algorithm=hashes.SHA256(),
    #         length=length,
    #         salt=os.urandom(16), # Use a unique salt for each session
    #         info=b'session key derivation',
    #         backend=default_backend()
    #     ).derive(shared_key)
    #     return derived_key


