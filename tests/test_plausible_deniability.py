import os
import pytest
from zyracrypt.core_cryptography.plausible_deniability import PlausibleDeniability
from zyracrypt.specialized_security.steganography_unit import SteganographyUnit
from PIL import Image

class TestPlausibleDeniability:
    @pytest.fixture
    def engine(self):
        return PlausibleDeniability()

    @pytest.fixture
    def master_key(self):
        return os.urandom(32)

    def test_container_creation_and_reveal(self, engine, master_key):
        """Test creating a hidden container and revealing data from it."""
        real_data = b"This is top secret information."
        container_size = 1024
        
        container = engine.create_hidden_container(real_data, container_size, master_key)
        
        # Verify container size is constant
        assert len(container) == container_size
        
        # Reveal data
        revealed_data = engine.reveal_from_container(container, master_key)
        assert revealed_data == real_data

    def test_container_with_wrong_key(self, engine, master_key):
        """Test revealing data with an incorrect key should fail."""
        real_data = b"Secret data"
        container = engine.create_hidden_container(real_data, 512, master_key)
        
        wrong_key = os.urandom(32)
        with pytest.raises(ValueError, match="Failed to reveal hidden data"):
            engine.reveal_from_container(container, wrong_key)

    def test_image_steganography(self, engine, master_key, tmp_path):
        """Test hiding and revealing data in an image."""
        # Create a dummy image
        img_path = tmp_path / "test_input.png"
        out_path = tmp_path / "test_output.png"
        img = Image.new('RGB', (100, 100), color=(73, 109, 137))
        img.save(img_path)
        
        secret_message = b"Steganography works!"
        
        # Hide
        engine.hide_in_image(str(img_path), secret_message, str(out_path), master_key)
        
        # Reveal
        revealed = engine.reveal_from_image(str(out_path), master_key)
        assert revealed == secret_message

    def test_steganography_unit_wrapper(self, tmp_path):
        """Test the SteganographyUnit wrapper class."""
        unit = SteganographyUnit()
        img_path = tmp_path / "unit_input.png"
        out_path = tmp_path / "unit_output.png"
        img = Image.new('RGB', (50, 50), color='red')
        img.save(img_path)
        
        message = "Hello from ZyraCrypt Unit"
        password = "secure_password_123"
        
        unit.hide_message_in_image(str(img_path), message, str(out_path), password)
        extracted = unit.extract_message_from_image(str(out_path), password)
        
        assert extracted == message
