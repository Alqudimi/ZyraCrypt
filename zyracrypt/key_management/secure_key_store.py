"""JSON-backed keystore for named symmetric keys with optional expiration."""


import json
import os
import tempfile
from datetime import datetime, timedelta
from typing import Any


class SecureKeyStore:
    """Stores named keys in a JSON file and enforces expiration on retrieval."""
    def __init__(self, storage_path: str = "./key_store.json") -> None:
        """Initialize the keystore.

        Args:
            storage_path: Path of the JSON keystore file.
        """
        self.storage_path = storage_path
        self.keys: dict[str, dict[str, Any]] = self._load_keys()

    def _load_keys(self) -> dict[str, dict[str, Any]]:
        """Load the keystore file and validate its structure.

        Returns:
            The parsed keystore (an empty dict when the file does not
            exist yet).

        Raises:
            ValueError: If the file exists but is not valid JSON or its
                top level is not a JSON object (corrupted or tampered
                store) — with a message naming the offending file.
        """
        if not os.path.exists(self.storage_path):
            return {}
        with open(self.storage_path) as f:
            try:
                data = json.load(f)
            except json.JSONDecodeError as exc:
                raise ValueError(
                    f"Keystore file {self.storage_path} is corrupted "
                    f"(invalid JSON): {exc}"
                ) from exc
        if not isinstance(data, dict):
            raise ValueError(
                f"Keystore file {self.storage_path} is corrupted "
                f"(expected a JSON object, got {type(data).__name__})."
            )
        return data

    def _save_keys(self) -> None:
        """Persist the store atomically (write to a temp file, then replace)."""
        directory = os.path.dirname(os.path.abspath(self.storage_path))
        fd, tmp_path = tempfile.mkstemp(
            prefix=".key_store_", suffix=".tmp", dir=directory
        )
        try:
            with os.fdopen(fd, "w") as f:
                json.dump(self.keys, f, indent=4)
            os.replace(tmp_path, self.storage_path)
        except BaseException:
            if os.path.exists(tmp_path):
                os.unlink(tmp_path)
            raise

    def store_key(
        self, key_id: str, key_material: bytes, expiration_days: int | None = None
    ) -> None:
        """Stores a key securely with an optional expiration date."""
        expiration_date = None
        if expiration_days:
            expiration_date = (datetime.now() + timedelta(days=expiration_days)).isoformat()

        self.keys[key_id] = {
            "key_material": key_material.hex(), # Store as hex string
            "expiration_date": expiration_date,
            "created_at": datetime.now().isoformat(),
            "version": 1,
            "history": []
        }
        self._save_keys()

    def get_key(self, key_id: str) -> bytes:
        """Retrieves a key, checking for expiration."""
        key_info = self.keys.get(key_id)
        if not key_info:
            raise ValueError(f"Key with ID {key_id} not found.")

        if key_info["expiration_date"]:
            if datetime.now() > datetime.fromisoformat(key_info["expiration_date"]):
                raise ValueError(f"Key with ID {key_id} has expired.")

        return bytes.fromhex(key_info["key_material"])

    def delete_key(self, key_id: str) -> None:
        """Deletes a key from the store."""
        if key_id in self.keys:
            del self.keys[key_id]
            self._save_keys()
        else:
            raise ValueError(f"Key with ID {key_id} not found.")

    def list_keys(self) -> dict[str, Any]:
        """Lists all stored keys (excluding key material)."""
        return {
            k: {
                "expiration_date": v["expiration_date"],
                "created_at": v["created_at"],
                "version": v.get("version", 1),
            }
            for k, v in self.keys.items()
        }

    def rotate(
        self,
        key_id: str,
        new_key: bytes | None = None,
        *,
        expiration_days: int | None = None,
        keep_history: int = 1,
    ) -> dict[str, Any]:
        """Rotate a key: atomically replace its material and keep history.

        The previous material stays retrievable through
        :meth:`get_key_version` for a bounded transition window, so data
        encrypted with the old version can be decrypted and re-encrypted
        with the new one (re-encryption migration). The store file is
        rewritten atomically, so an interrupted rotation cannot corrupt
        the keystore; if persisting fails, the in-memory store keeps the
        pre-rotation material as well.

        Args:
            key_id: Identifier of the key to rotate.
            new_key: Optional new material (bytes). When omitted, random
                bytes with the same length as the current material are
                generated.
            expiration_days: Optional new expiration window counted from
                now; the current expiration policy is kept when omitted.
            keep_history: How many previous versions to retain (0 keeps
                none).

        Returns:
            Metadata of the new version: ``key_id``, ``version``,
            ``key_length``, ``created_at``, ``expiration_date`` and
            ``previous_versions`` (no key material).

        Raises:
            TypeError: If ``new_key`` is not bytes/bytearray or
                ``keep_history`` is not an int.
            ValueError: If the key does not exist, ``new_key`` is empty,
                ``keep_history`` is negative, or ``expiration_days`` is
                not positive.
        """
        entry = self.keys.get(key_id)
        if entry is None:
            raise ValueError(f"Key with ID {key_id} not found.")
        if new_key is not None:
            if not isinstance(new_key, (bytes, bytearray)):
                raise TypeError("new_key must be bytes or None.")
            if len(new_key) == 0:
                raise ValueError("new_key must not be empty.")
        if not isinstance(keep_history, int) or isinstance(keep_history, bool):
            raise TypeError("keep_history must be an int.")
        if keep_history < 0:
            raise ValueError("keep_history must be >= 0.")
        if expiration_days is not None and expiration_days <= 0:
            raise ValueError("expiration_days must be positive.")

        now = datetime.now()
        old_material_hex = entry["key_material"]
        old_version = entry.get("version", 1)
        current_material = bytes.fromhex(old_material_hex)

        if new_key is None:
            fresh = os.urandom(len(current_material))
        else:
            fresh = bytes(new_key)

        history = list(entry.get("history", []))
        history.append(
            {
                "material": old_material_hex,
                "version": old_version,
                "rotated_at": now.isoformat(),
            }
        )
        history = history[-keep_history:] if keep_history > 0 else []

        new_entry = dict(entry)
        new_entry["key_material"] = fresh.hex()
        new_entry["version"] = old_version + 1
        new_entry["history"] = history
        new_entry["created_at"] = now.isoformat()
        if expiration_days is not None:
            new_entry["expiration_date"] = (
                now + timedelta(days=expiration_days)
            ).isoformat()

        # Persist first, then commit to memory: if the write fails the
        # in-memory store must keep the pre-rotation material, so a failed
        # rotation is atomic on disk *and* in memory.
        backup = self.keys
        self.keys = {**self.keys, key_id: new_entry}
        try:
            self._save_keys()
        except BaseException:
            self.keys = backup
            raise

        return {
            "key_id": key_id,
            "version": new_entry["version"],
            "key_length": len(fresh),
            "created_at": new_entry["created_at"],
            "expiration_date": new_entry["expiration_date"],
            "previous_versions": [h["version"] for h in history],
        }

    def get_key_version(self, key_id: str, version: int) -> bytes:
        """Retrieve the material of a specific (current or historical) version.

        Args:
            key_id: Identifier of the key.
            version: Version to retrieve; the current version is always
                available (subject to the same expiration check as
                :meth:`get_key`), older ones only while inside the
                bounded history kept by :meth:`rotate`. Historical
                versions stay retrievable regardless of expiration —
                they exist for the re-encryption migration window.

        Returns:
            The key material for that version.

        Raises:
            TypeError: If ``version`` is not an int.
            ValueError: If the key does not exist or the version has
                aged out of the history (or never existed).
        """
        entry = self.keys.get(key_id)
        if entry is None:
            raise ValueError(f"Key with ID {key_id} not found.")
        if not isinstance(version, int) or isinstance(version, bool):
            raise TypeError("version must be an int.")
        if version == entry.get("version", 1):
            # Same expiration enforcement as get_key: the current version
            # of an expired key must not stay usable through this path.
            if entry.get("expiration_date"):
                if datetime.now() > datetime.fromisoformat(entry["expiration_date"]):
                    raise ValueError(f"Key with ID {key_id} has expired.")
            return bytes.fromhex(entry["key_material"])
        # Historical versions stay retrievable regardless of expiration:
        # they exist for the bounded re-encryption migration window.
        for item in entry.get("history", []):
            if item["version"] == version:
                return bytes.fromhex(item["material"])
        raise ValueError(
            f"Version {version} of key {key_id} is not available "
            "(aged out of history or never existed)."
        )


