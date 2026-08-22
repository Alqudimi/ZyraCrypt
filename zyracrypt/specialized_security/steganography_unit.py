import os
import hashlib
from zyracrypt.core_cryptography.plausible_deniability import PlausibleDeniability

class SteganographyUnit:
    """
    Specialized unit for steganography operations.
    Wraps PlausibleDeniability features for easier use in specialized security contexts.
    """
    
    def __init__(self):
        self.engine = PlausibleDeniability()

    def hide_message_in_image(self, image_path: str, message: str, output_path: str, password: str):
        """Hides a text message in an image using a password."""
        key = self._password_to_key(password)
        self.engine.hide_in_image(image_path, message.encode('utf-8'), output_path, key)

    def extract_message_from_image(self, image_path: str, password: str) -> str:
        """Extracts a text message from an image using a password."""
        key = self._password_to_key(password)
        data = self.engine.reveal_from_image(image_path, key)
        return data.decode('utf-8')

    def _password_to_key(self, password: str) -> bytes:
        """Simple password to key derivation for steganography."""
        return hashlib.sha256(password.encode()).digest()
