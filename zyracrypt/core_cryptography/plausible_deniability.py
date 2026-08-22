import os
import hashlib
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes

class PlausibleDeniability:
    def __init__(self):
        pass

    def _derive_key(self, master_key: bytes) -> bytes:
        h = hashes.Hash(hashes.SHA256())
        h.update(master_key)
        return h.finalize()

    def create_hidden_container(self, real_data: bytes, container_size: int, master_key: bytes) -> bytes:
        key = self._derive_key(master_key)
        aesgcm = AESGCM(key)
        nonce = os.urandom(12)
        ciphertext = aesgcm.encrypt(nonce, real_data, None)
        
        # Structure: [Nonce (12)] [Len (4)] [Ciphertext (N)]
        len_header = len(ciphertext).to_bytes(4, byteorder='big')
        payload = nonce + len_header + ciphertext
        
        if len(payload) > container_size:
            raise ValueError("Data too large")
            
        return payload + os.urandom(container_size - len(payload))

    def reveal_from_container(self, container: bytes, master_key: bytes) -> bytes:
        key = self._derive_key(master_key)
        aesgcm = AESGCM(key)
        
        try:
            nonce = container[:12]
            data_len = int.from_bytes(container[12:16], byteorder='big')
            ciphertext = container[16 : 16 + data_len]
            return aesgcm.decrypt(nonce, ciphertext, None)
        except Exception as e:
            raise ValueError("Failed to reveal hidden data") from e

    def hide_in_image(self, image_path: str, secret_data: bytes, output_path: str, master_key: bytes):
        from PIL import Image
        import numpy as np
        
        key = self._derive_key(master_key)
        aesgcm = AESGCM(key)
        nonce = os.urandom(12)
        ciphertext = aesgcm.encrypt(nonce, secret_data, None)
        
        full_payload = len(ciphertext).to_bytes(4, byteorder='big') + nonce + ciphertext
        bits = []
        for byte in full_payload:
            for i in range(8):
                bits.append((byte >> (7 - i)) & 1)
        
        img = Image.open(image_path).convert('RGB')
        data = np.array(img)
        flat_data = data.flatten().astype(int)
        
        if len(bits) > flat_data.size:
            raise ValueError("Image too small")
            
        for i in range(len(bits)):
            flat_data[i] = (flat_data[i] & ~1) | bits[i]
            
        new_img = Image.fromarray(flat_data.reshape(data.shape).astype('uint8'), 'RGB')
        new_img.save(output_path, format='PNG')

    def reveal_from_image(self, image_path: str, master_key: bytes) -> bytes:
        from PIL import Image
        import numpy as np
        
        img = Image.open(image_path).convert('RGB')
        data = np.array(img)
        flat_data = data.flatten()
        
        def bits_to_bytes(bit_list):
            return bytes(int("".join(map(str, bit_list[i:i+8])), 2) for i in range(0, len(bit_list), 8))
            
        length_bits = [flat_data[i] & 1 for i in range(32)]
        payload_length = int.from_bytes(bits_to_bytes(length_bits), byteorder='big')
        
        payload_bits = [flat_data[i] & 1 for i in range(32, 32 + (12 + payload_length) * 8)]
        payload = bits_to_bytes(payload_bits)
        
        key = self._derive_key(master_key)
        aesgcm = AESGCM(key)
        nonce, ciphertext = payload[:12], payload[12:]
        
        try:
            return aesgcm.decrypt(nonce, ciphertext, None)
        except Exception as e:
            raise ValueError("Failed to decrypt image data") from e
